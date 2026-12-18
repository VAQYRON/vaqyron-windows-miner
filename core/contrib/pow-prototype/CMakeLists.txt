cmake_minimum_required(VERSION 3.20)
project(vaqyron_pow_prototype LANGUAGES C CXX)

if(NOT WIN32 OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "This standalone prototype currently supports Windows x64 only.")
endif()

find_package(Git REQUIRED)

function(verify_pinned_dependency directory expected_commit)
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" -C "${CMAKE_CURRENT_SOURCE_DIR}/${directory}" rev-parse HEAD
        RESULT_VARIABLE git_result
        OUTPUT_VARIABLE actual_commit
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET)
    if(NOT git_result EQUAL 0 OR NOT actual_commit STREQUAL expected_commit)
        message(FATAL_ERROR
            "${directory} must be checked out at ${expected_commit}; got '${actual_commit}'")
    endif()
endfunction()

verify_pinned_dependency("deps/RandomX" "7607fb2faed24d5a679e139a9828d194bbc644a4")
verify_pinned_dependency("deps/yespower" "1977c283bc43eed5a2c2579e02d6d996e49866b0")

add_subdirectory(deps/RandomX "${CMAKE_CURRENT_BINARY_DIR}/randomx" EXCLUDE_FROM_ALL)

set(YESPOWER_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/deps/yespower")
add_library(yespower_opt STATIC
    "${YESPOWER_SOURCE_DIR}/yespower-opt.c"
    "${YESPOWER_SOURCE_DIR}/sha256.c")
target_include_directories(yespower_opt PUBLIC "${YESPOWER_SOURCE_DIR}")
target_compile_definitions(yespower_opt PRIVATE __SSE2__)
target_compile_options(yespower_opt PRIVATE $<$<C_COMPILER_ID:MSVC>:/O2>)

add_library(yespower_reference STATIC
    "${YESPOWER_SOURCE_DIR}/yespower-ref.c"
    "${YESPOWER_SOURCE_DIR}/sha256.c")
target_include_directories(yespower_reference PUBLIC "${YESPOWER_SOURCE_DIR}")
target_compile_definitions(yespower_reference PRIVATE
    yespower=vaqyron_prototype_yespower_reference
    yespower_tls=vaqyron_prototype_yespower_tls_reference
    yespower_init_local=vaqyron_prototype_yespower_init_local_reference
    yespower_free_local=vaqyron_prototype_yespower_free_local_reference)
target_compile_options(yespower_reference PRIVATE $<$<C_COMPILER_ID:MSVC>:/O2>)

add_executable(vaqyron-pow-prototype src/pow_bench.cpp)
target_compile_features(vaqyron-pow-prototype PRIVATE cxx_std_17)
target_compile_definitions(vaqyron-pow-prototype PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
target_link_libraries(vaqyron-pow-prototype PRIVATE
    randomx
    yespower_opt
    yespower_reference
    bcrypt
    psapi)
target_compile_definitions(vaqyron-pow-prototype PRIVATE
    VAQYRON_RANDOMX_COMMIT="7607fb2faed24d5a679e139a9828d194bbc644a4"
    VAQYRON_YESPOWER_COMMIT="1977c283bc43eed5a2c2579e02d6d996e49866b0"
    VAQYRON_BUILD_CONFIG="$<CONFIG>")

add_executable(yespower-profile-worker src/yespower_profile_worker.cpp)
target_compile_features(yespower-profile-worker PRIVATE cxx_std_17)
target_link_libraries(yespower-profile-worker PRIVATE yespower_opt yespower_reference)

if(MSVC)
    target_compile_options(vaqyron-pow-prototype PRIVATE /W4 /permissive-)
    target_compile_options(yespower-profile-worker PRIVATE /W4 /permissive-)
endif()
