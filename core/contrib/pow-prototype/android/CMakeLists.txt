cmake_minimum_required(VERSION 3.20)
project(vaqyron_yespower_android_prototype LANGUAGES C)

if(NOT ANDROID OR NOT ANDROID_ABI STREQUAL "arm64-v8a")
    message(FATAL_ERROR "Configure with the Android NDK for arm64-v8a.")
endif()

find_package(Git REQUIRED)
execute_process(
    COMMAND "${GIT_EXECUTABLE}" -C "${CMAKE_CURRENT_SOURCE_DIR}/../deps/yespower" rev-parse HEAD
    RESULT_VARIABLE git_result
    OUTPUT_VARIABLE yespower_commit
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_QUIET)
if(NOT git_result EQUAL 0 OR
   NOT yespower_commit STREQUAL "1977c283bc43eed5a2c2579e02d6d996e49866b0")
    message(FATAL_ERROR
        "Pinned yespower checkout required; got '${yespower_commit}'")
endif()

set(YESPOWER_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../deps/yespower")
set(YESPOWER_COMMON "${YESPOWER_SOURCE_DIR}/sha256.c")

function(add_yespower_vector target implementation)
    add_executable("${target}"
        yespower_vector.c
        "${YESPOWER_SOURCE_DIR}/yespower-${implementation}.c"
        "${YESPOWER_COMMON}")
    target_include_directories("${target}" PRIVATE "${YESPOWER_SOURCE_DIR}")
    target_compile_features("${target}" PRIVATE c_std_11)
    target_compile_options("${target}" PRIVATE -O2 -Wall -Wextra)
endfunction()

add_yespower_vector(yespower-arm64-reference ref)
add_yespower_vector(yespower-arm64-generic-opt opt)

add_executable(yespower-arm64-consensus-kat
    yespower_consensus_kat.c
    "${YESPOWER_SOURCE_DIR}/yespower-opt.c"
    "${YESPOWER_COMMON}")
target_include_directories(yespower-arm64-consensus-kat PRIVATE "${YESPOWER_SOURCE_DIR}")
target_compile_features(yespower-arm64-consensus-kat PRIVATE c_std_11)
target_compile_options(yespower-arm64-consensus-kat PRIVATE -O2 -Wall -Wextra)

add_library(yespower_reference STATIC
    "${YESPOWER_SOURCE_DIR}/yespower-ref.c"
    "${YESPOWER_COMMON}")
target_include_directories(yespower_reference PUBLIC "${YESPOWER_SOURCE_DIR}")
target_compile_definitions(yespower_reference PRIVATE
    yespower=vaqyron_prototype_yespower_reference
    yespower_tls=vaqyron_prototype_yespower_tls_reference
    yespower_init_local=vaqyron_prototype_yespower_init_local_reference
    yespower_free_local=vaqyron_prototype_yespower_free_local_reference)
target_compile_features(yespower_reference PRIVATE c_std_11)
target_compile_options(yespower_reference PRIVATE -O2 -Wall -Wextra)

add_executable(yespower-arm64-profile-worker
    yespower_profile_worker.c
    "${YESPOWER_SOURCE_DIR}/yespower-opt.c")
target_include_directories(yespower-arm64-profile-worker PRIVATE "${YESPOWER_SOURCE_DIR}")
target_compile_features(yespower-arm64-profile-worker PRIVATE c_std_11)
target_compile_options(yespower-arm64-profile-worker PRIVATE -O2 -Wall -Wextra)
target_link_libraries(yespower-arm64-profile-worker PRIVATE yespower_reference)
