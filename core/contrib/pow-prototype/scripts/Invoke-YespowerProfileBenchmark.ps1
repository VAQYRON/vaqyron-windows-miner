param(
    [switch]$RunBenchmark
)

$ErrorActionPreference = 'Stop'

if (-not $RunBenchmark) {
    Write-Output 'Dry invocation only. Pass -RunBenchmark to explicitly run the bounded prototype benchmark.'
    exit 0
}

$worker = Join-Path $PSScriptRoot '..\build\harness-release\Release\yespower-profile-worker.exe'
$worker = [System.IO.Path]::GetFullPath($worker)
if (-not (Test-Path -LiteralPath $worker -PathType Leaf)) {
    throw "Profile worker not found: $worker"
}

$profiles = @(
    [PSCustomObject]@{ Name = 'L'; N = 1024; R = 8 },
    [PSCustomObject]@{ Name = 'B'; N = 2048; R = 16 },
    [PSCustomObject]@{ Name = 'H'; N = 4096; R = 32 }
)
$operationTimeoutMs = 10000
$stageBSampleLimit = 20
$stageBAggregateMs = 30000
$profileResults = [System.Collections.Generic.List[object]]::new()

function Get-PercentileNearestRank([double[]]$SortedValues, [double]$Percentile) {
    $rank = [int][Math]::Ceiling($Percentile * $SortedValues.Count)
    return $SortedValues[$rank - 1]
}

function Get-WorkspaceBytes([int]$N, [int]$R) {
    return [long](128 * $R * $N + 256 * $R + 64 + 98304)
}

foreach ($profile in $profiles) {
    $startInfo = [System.Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = $worker
    $startInfo.Arguments = $profile.Name
    $startInfo.WorkingDirectory = Split-Path -Parent $worker
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardInput = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true

    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $startInfo
    [void]$process.Start()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    $readyTask = $process.StandardOutput.ReadLineAsync()
    if (-not $readyTask.Wait(5000)) {
        $process.Kill()
        $process.WaitForExit()
        throw "Worker startup timed out for profile $($profile.Name)"
    }
    $ready = $readyTask.Result | ConvertFrom-Json
    if ($ready.ready -ne $true -or $ready.profile -ne $profile.Name) {
        $process.Kill()
        $process.WaitForExit()
        throw "Worker readiness response was invalid for profile $($profile.Name)"
    }

    $baselineWorkingSet = [long]$process.WorkingSet64
    $peakWorkingSet = $baselineWorkingSet
    $stageA = [System.Collections.Generic.List[object]]::new()
    $stageB = [System.Collections.Generic.List[object]]::new()
    $errors = [System.Collections.Generic.List[string]]::new()
    $optimizedDigest = ''
    $referenceDigest = ''
    $timedOut = $false
    $correctnessMismatch = $false

    function Invoke-HashRequest(
        [System.Diagnostics.Process]$HashProcess,
        [string]$ProfileName,
        [string]$Implementation,
        [string]$SampleType,
        [int]$SampleIndex,
        [int]$TimeoutMs,
        [ref]$PeakBytes
    ) {
        $request = "HASH`t$Implementation`t$SampleType`t$SampleIndex"
        $HashProcess.StandardInput.WriteLine($request)
        $HashProcess.StandardInput.Flush()

        $responseTask = $HashProcess.StandardOutput.ReadLineAsync()
        $hostTimer = [System.Diagnostics.Stopwatch]::StartNew()
        while (-not $responseTask.IsCompleted -and $hostTimer.ElapsedMilliseconds -lt $TimeoutMs) {
            Start-Sleep -Milliseconds 5
            try {
                $HashProcess.Refresh()
                if ($HashProcess.WorkingSet64 -gt $PeakBytes.Value) {
                    $PeakBytes.Value = [long]$HashProcess.WorkingSet64
                }
                if ($HashProcess.PeakWorkingSet64 -gt $PeakBytes.Value) {
                    $PeakBytes.Value = [long]$HashProcess.PeakWorkingSet64
                }
            } catch {
                break
            }
        }
        $hostTimer.Stop()
        if (-not $responseTask.IsCompleted) {
            return [PSCustomObject]@{
                TimedOut = $true
                Response = $null
                HostWaitMs = $hostTimer.Elapsed.TotalMilliseconds
            }
        }

        $line = $responseTask.Result
        if ($null -eq $line) {
            throw "Worker exited without a response for $ProfileName/$SampleType/$SampleIndex"
        }
        $response = $line | ConvertFrom-Json
        if ($response.profile -cne $ProfileName -or
            $response.implementation -cne $Implementation -or
            $response.sample_type -cne $SampleType -or
            [int]$response.sample_index -ne $SampleIndex) {
            throw "Worker response metadata mismatch for $ProfileName/$SampleType/$SampleIndex"
        }
        if ($response.success -ne $true -or
            $response.digest -cnotmatch '^[0-9a-f]{64}$' -or
            [string]$response.digest.Length -ne 64 -or
            $null -eq $response.hash_latency_ns -or
            [long]$response.hash_latency_ns -lt 0) {
            throw "Worker response failed strict digest/latency validation for $ProfileName/$SampleType/$SampleIndex"
        }
        return [PSCustomObject]@{
            TimedOut = $false
            Response = $response
            HostWaitMs = $hostTimer.Elapsed.TotalMilliseconds
        }
    }

    try {
        $cold = Invoke-HashRequest $process $profile.Name 'optimized' 'cold' 1 $operationTimeoutMs ([ref]$peakWorkingSet)
        if ($cold.TimedOut) { $timedOut = $true; [void]$errors.Add('cold operation exceeded 10-second host timeout') }
        else { [void]$stageA.Add($cold.Response); $optimizedDigest = $cold.Response.digest }

        if (-not $timedOut -and $errors.Count -eq 0) {
            $warm = Invoke-HashRequest $process $profile.Name 'optimized' 'warm' 1 $operationTimeoutMs ([ref]$peakWorkingSet)
            if ($warm.TimedOut) { $timedOut = $true; [void]$errors.Add('warm operation exceeded 10-second host timeout') }
            else {
                [void]$stageA.Add($warm.Response)
                if ($warm.Response.digest -cne $optimizedDigest) {
                    $correctnessMismatch = $true
                    [void]$errors.Add('cold/warm optimized digest mismatch')
                }
            }
        }

        if (-not $timedOut -and $errors.Count -eq 0) {
            $reference = Invoke-HashRequest $process $profile.Name 'reference' 'parity' 1 $operationTimeoutMs ([ref]$peakWorkingSet)
            if ($reference.TimedOut) { $timedOut = $true; [void]$errors.Add('reference parity operation exceeded 10-second host timeout') }
            else {
                [void]$stageA.Add($reference.Response)
                $referenceDigest = $reference.Response.digest
                if ($referenceDigest -cne $optimizedDigest) {
                    $correctnessMismatch = $true
                    [void]$errors.Add('optimized/reference digest mismatch')
                }
            }
        }

        $stageBTimer = [System.Diagnostics.Stopwatch]::StartNew()
        if (-not $timedOut -and $errors.Count -eq 0) {
            for ($sampleIndex = 1; $sampleIndex -le $stageBSampleLimit; $sampleIndex++) {
                $remainingMs = [int][Math]::Floor($stageBAggregateMs - $stageBTimer.Elapsed.TotalMilliseconds)
                if ($remainingMs -le 0) {
                    [void]$errors.Add('Stage B aggregate 30-second cap reached')
                    break
                }
                $requestTimeout = [Math]::Min($operationTimeoutMs, $remainingMs)
                $sample = Invoke-HashRequest $process $profile.Name 'optimized' 'stage_b' $sampleIndex $requestTimeout ([ref]$peakWorkingSet)
                if ($sample.TimedOut) {
                    $timedOut = $true
                    [void]$errors.Add("Stage B sample $sampleIndex exceeded its host timeout")
                    break
                }
                if ($sample.Response.digest -cne $optimizedDigest) {
                    $correctnessMismatch = $true
                    [void]$errors.Add("Stage B sample $sampleIndex digest mismatch")
                    break
                }
                [void]$stageB.Add($sample.Response)
            }
        }
        $stageBTimer.Stop()
    } catch {
        [void]$errors.Add($_.Exception.Message)
    }

    if ($timedOut -and -not $process.HasExited) {
        $process.Kill()
        $process.WaitForExit()
    } elseif (-not $process.HasExited) {
        $process.StandardInput.WriteLine('QUIT')
        $process.StandardInput.Flush()
        if (-not $process.WaitForExit(2000)) {
            $process.Kill()
            $process.WaitForExit()
            [void]$errors.Add('worker did not exit after QUIT')
        }
    }

    $workerStderr = $stderrTask.Result.Trim()
    if ($workerStderr) { [void]$errors.Add("worker stderr: $workerStderr") }
    try {
        $process.Refresh()
        if ($process.WorkingSet64 -gt $peakWorkingSet) {
            $peakWorkingSet = [long]$process.WorkingSet64
        }
        if ($process.PeakWorkingSet64 -gt $peakWorkingSet) {
            $peakWorkingSet = [long]$process.PeakWorkingSet64
        }
    } catch {}
    $process.Dispose()

    $stageBLatencyNs = @($stageB | ForEach-Object { [long]$_.hash_latency_ns } | Sort-Object)
    $stageBStats = [PSCustomObject]@{ Count = $stageBLatencyNs.Count; MinNs = $null; MedianNs = $null; P95Ns = $null; MaxNs = $null }
    if ($stageBLatencyNs.Count -gt 0) {
        $stageBStats.MinNs = $stageBLatencyNs[0]
        $stageBStats.MaxNs = $stageBLatencyNs[-1]
        $stageBStats.P95Ns = Get-PercentileNearestRank $stageBLatencyNs 0.95
        $middle = [int][Math]::Floor($stageBLatencyNs.Count / 2)
        if (($stageBLatencyNs.Count % 2) -eq 0) {
            $stageBStats.MedianNs = ($stageBLatencyNs[$middle - 1] + $stageBLatencyNs[$middle]) / 2
        } else {
            $stageBStats.MedianNs = $stageBLatencyNs[$middle]
        }
    }

    $workspaceBytes = Get-WorkspaceBytes $profile.N $profile.R
    $pcScreenClassification = 'INSUFFICIENT_DATA'
    if ($correctnessMismatch) {
        $pcScreenClassification = 'PC_SCREEN_FAIL'
    } elseif (-not $timedOut -and $errors.Count -eq 0 -and
        $stageBLatencyNs.Count -eq $stageBSampleLimit) {
        if ($stageBStats.P95Ns -le 1500000000 -and
            $workspaceBytes -le (17 * 1024 * 1024)) {
            $pcScreenClassification = 'PC_SCREEN_PASS'
        } else {
            $pcScreenClassification = 'PC_SCREEN_FAIL'
        }
    }

    $result = [PSCustomObject]@{
        Profile = $profile.Name
        N = $profile.N
        R = $profile.R
        OptimizedDigest = $optimizedDigest
        ReferenceDigest = $referenceDigest
        Parity = ($optimizedDigest.Length -eq 64 -and $optimizedDigest -ceq $referenceDigest)
        ColdInternalLatencyNs = @($stageA | Where-Object sample_type -eq 'cold' | ForEach-Object hash_latency_ns)
        WarmInternalLatencyNs = @($stageA | Where-Object sample_type -eq 'warm' | ForEach-Object hash_latency_ns)
        StageBSamples = @($stageB | ForEach-Object { [PSCustomObject]@{ Index = $_.sample_index; LatencyNs = $_.hash_latency_ns; Digest = $_.digest } })
        StageBStats = $stageBStats
        StageBAggregateWallMs = [Math]::Round($stageBTimer.Elapsed.TotalMilliseconds, 3)
        AlgorithmWorkspaceBytes = $workspaceBytes
        ProcessBaselineWorkingSetBytes = $baselineWorkingSet
        ProcessPeakWorkingSetBytes = $peakWorkingSet
        ProcessIncrementalWorkingSetBytes = [Math]::Max(0, $peakWorkingSet - $baselineWorkingSet)
        TimedOut = $timedOut
        Errors = @($errors)
        PcScreenClassification = $pcScreenClassification
    }
    $profileResults.Add($result)
    $result | ConvertTo-Json -Depth 5 -Compress | Write-Output
}

$profileResults | ConvertTo-Json -Depth 6 | Write-Output
