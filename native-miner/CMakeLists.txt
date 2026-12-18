cmake_minimum_required(VERSION 3.20)
project(vaqyron_miner_offline LANGUAGES CXX)

set(VAQYRON_CORE_ROOT "" CACHE PATH "Path to the authoritative vaqyron-core checkout")
if(NOT EXISTS "${VAQYRON_CORE_ROOT}/src/crypto/yespower/yespower.h")
    message(FATAL_ERROR "Set VAQYRON_CORE_ROOT to a vaqyron-core source checkout.")
endif()

if(WIN32)
    find_library(VAQYRON_YESPOWER_LIBRARY
        NAMES bitcoin_yespower
        PATHS "${VAQYRON_CORE_ROOT}/build/lib/Release"
        NO_DEFAULT_PATH
        REQUIRED
    )
else()
    set(VAQYRON_YESPOWER_LIBRARY "" CACHE FILEPATH
        "Explicit path to the verified VAQYRON Core Yespower library")
    if(NOT VAQYRON_YESPOWER_LIBRARY)
        message(FATAL_ERROR
            "Set VAQYRON_YESPOWER_LIBRARY to the verified Linux VAQYRON Core Yespower library.")
    endif()
    if(NOT IS_ABSOLUTE "${VAQYRON_YESPOWER_LIBRARY}"
            OR NOT EXISTS "${VAQYRON_YESPOWER_LIBRARY}"
            OR IS_DIRECTORY "${VAQYRON_YESPOWER_LIBRARY}")
        message(FATAL_ERROR
            "VAQYRON_YESPOWER_LIBRARY must be an absolute path to an existing library file.")
    endif()
endif()

add_executable(vaqyron-miner-offline
    mining_engine.cpp
    yespower_adapter.cpp
    offline_cli.cpp
)
add_library(vaqyron_yespower_bridge SHARED
    yespower_bridge.cpp
    yespower_adapter.cpp
)
target_compile_features(vaqyron_yespower_bridge PRIVATE cxx_std_17)
target_include_directories(vaqyron_yespower_bridge PRIVATE
    "${VAQYRON_CORE_ROOT}/src/crypto/yespower"
)
target_link_libraries(vaqyron_yespower_bridge PRIVATE "${VAQYRON_YESPOWER_LIBRARY}")
set_target_properties(vaqyron_yespower_bridge PROPERTIES
    OUTPUT_NAME "vaqyron_yespower_bridge"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/../bin/step3181"
    RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_CURRENT_SOURCE_DIR}/../bin/step3181"
)
target_compile_features(vaqyron-miner-offline PRIVATE cxx_std_17)
target_include_directories(vaqyron-miner-offline PRIVATE
    "${VAQYRON_CORE_ROOT}/src/crypto/yespower"
)
target_link_libraries(vaqyron-miner-offline PRIVATE "${VAQYRON_YESPOWER_LIBRARY}")
set_target_properties(vaqyron-miner-offline PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/../bin"
    RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_CURRENT_SOURCE_DIR}/../bin"
)

add_executable(vaqyron-miner-worker-offline-self-test
    mining_engine.cpp
    yespower_adapter.cpp
    mining_worker.cpp
    mining_worker_self_test.cpp
)
target_compile_features(vaqyron-miner-worker-offline-self-test PRIVATE cxx_std_17)
target_include_directories(vaqyron-miner-worker-offline-self-test PRIVATE
    "${VAQYRON_CORE_ROOT}/src/crypto/yespower"
)
target_link_libraries(vaqyron-miner-worker-offline-self-test PRIVATE
    "${VAQYRON_YESPOWER_LIBRARY}"
)
set_target_properties(vaqyron-miner-worker-offline-self-test PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/worker-test-bin"
    RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_CURRENT_BINARY_DIR}/worker-test-bin"
)

option(VAQYRON_BUILD_BLOCK_ASSEMBLER_SELF_TEST
    "Build the offline Core-backed block-assembly self-test" OFF)
if(VAQYRON_BUILD_BLOCK_ASSEMBLER_SELF_TEST)
    if(CMAKE_VERSION VERSION_LESS 3.22)
        message(FATAL_ERROR "The Core-backed adapter requires CMake 3.22 or newer.")
    endif()

    function(add_vaqyron_core_assembly_subproject)
        cmake_policy(PUSH)
        if(POLICY CMP0077)
            cmake_policy(SET CMP0077 NEW)
        endif()
        set(BUILD_BITCOIN_BIN OFF)
        set(BUILD_DAEMON OFF)
        set(BUILD_GUI OFF)
        set(BUILD_CLI OFF)
        set(BUILD_TESTS OFF)
        set(BUILD_TX OFF)
        set(BUILD_UTIL OFF)
        set(BUILD_UTIL_CHAINSTATE OFF)
        set(BUILD_KERNEL_LIB OFF)
        set(ENABLE_WALLET OFF)
        set(ENABLE_IPC OFF)
        set(WITH_ZMQ OFF)
        set(WITH_USDT OFF)
        set(BUILD_BENCH OFF)
        set(BUILD_FUZZ_BINARY OFF)
        set(BUILD_FOR_FUZZING OFF)
        set(ENABLE_EXTERNAL_SIGNER OFF)
        add_subdirectory(
            "${VAQYRON_CORE_ROOT}"
            "${CMAKE_CURRENT_BINARY_DIR}/vaqyron-core-subbuild"
            EXCLUDE_FROM_ALL
        )
        if(TARGET bitcoin_crypto)
            get_target_property(_vaqyron_crypto_links bitcoin_crypto LINK_LIBRARIES)
            if(_vaqyron_crypto_links)
                list(REMOVE_ITEM _vaqyron_crypto_links bitcoin_yespower)
                set_property(
                    TARGET bitcoin_crypto
                    PROPERTY LINK_LIBRARIES "${_vaqyron_crypto_links}"
                )
            endif()
            get_target_property(
                _vaqyron_crypto_interface_links
                bitcoin_crypto
                INTERFACE_LINK_LIBRARIES
            )
            if(_vaqyron_crypto_interface_links)
                list(REMOVE_ITEM
                    _vaqyron_crypto_interface_links
                    bitcoin_yespower
                    "$<LINK_ONLY:bitcoin_yespower>"
                )
                set_property(
                    TARGET bitcoin_crypto
                    PROPERTY INTERFACE_LINK_LIBRARIES
                        "${_vaqyron_crypto_interface_links}"
                )
            endif()
        endif()
        cmake_policy(POP)
    endfunction()
    add_vaqyron_core_assembly_subproject()

    add_executable(vaqyron-block-assembler-self-test
        block_assembler.cpp
        block_assembler_self_test.cpp
        mining_engine.cpp
        mining_worker.cpp
        mining_worker_runtime.cpp
        yespower_adapter.cpp
    )
    target_compile_features(vaqyron-block-assembler-self-test PRIVATE cxx_std_20)
    target_include_directories(vaqyron-block-assembler-self-test PRIVATE
        "${VAQYRON_CORE_ROOT}/src"
        "${VAQYRON_CORE_ROOT}/src/crypto/yespower"
        "${CMAKE_CURRENT_BINARY_DIR}/vaqyron-core-subbuild/src"
    )
    target_link_libraries(vaqyron-block-assembler-self-test PRIVATE
        bitcoin_consensus
        bitcoin_util
        core_interface
        "${VAQYRON_YESPOWER_LIBRARY}"
    )
    set_target_properties(vaqyron-block-assembler-self-test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/block-assembler-bin"
    )

    add_library(vaqyron-miner-worker-bridge SHARED
        block_assembler.cpp
        mining_engine.cpp
        mining_worker.cpp
        mining_worker_bridge.cpp
        mining_worker_runtime.cpp
        yespower_adapter.cpp
    )
    target_compile_definitions(vaqyron-miner-worker-bridge PRIVATE
        VAQYRON_MINER_BRIDGE_BUILD
    )
    target_compile_features(vaqyron-miner-worker-bridge PRIVATE cxx_std_20)
    target_include_directories(vaqyron-miner-worker-bridge PRIVATE
        "${VAQYRON_CORE_ROOT}/src"
        "${VAQYRON_CORE_ROOT}/src/crypto/yespower"
        "${CMAKE_CURRENT_BINARY_DIR}/vaqyron-core-subbuild/src"
    )
    target_link_libraries(vaqyron-miner-worker-bridge PRIVATE
        bitcoin_consensus
        bitcoin_util
        core_interface
        "${VAQYRON_YESPOWER_LIBRARY}"
    )
    set_target_properties(vaqyron-miner-worker-bridge PROPERTIES
        OUTPUT_NAME "vaqyron_mining_worker"
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/bridge-bin"
        RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_CURRENT_BINARY_DIR}/bridge-bin"
        LIBRARY_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/bridge-bin"
        LIBRARY_OUTPUT_DIRECTORY_RELEASE "${CMAKE_CURRENT_BINARY_DIR}/bridge-bin"
    )

    add_executable(vaqyron-miner-worker-bridge-self-test
        mining_worker_bridge_self_test.cpp
    )
    target_compile_features(vaqyron-miner-worker-bridge-self-test PRIVATE cxx_std_20)
    target_include_directories(vaqyron-miner-worker-bridge-self-test PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}"
    )
    target_link_libraries(vaqyron-miner-worker-bridge-self-test PRIVATE
        vaqyron-miner-worker-bridge
    )
    set_target_properties(vaqyron-miner-worker-bridge-self-test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/bridge-bin"
        RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_CURRENT_BINARY_DIR}/bridge-bin"
    )
endif()

enable_testing()
add_test(NAME vaqyron_miner_offline_self_test
    COMMAND vaqyron-miner-offline --self-test)

if(VAQYRON_BUILD_BLOCK_ASSEMBLER_SELF_TEST)
    add_test(NAME vaqyron_block_assembler_self_test
        COMMAND vaqyron-block-assembler-self-test)
    set_tests_properties(vaqyron_block_assembler_self_test PROPERTIES TIMEOUT 15)
    add_test(NAME vaqyron_miner_worker_bridge_self_test
        COMMAND vaqyron-miner-worker-bridge-self-test)
    set_tests_properties(
        vaqyron_miner_worker_bridge_self_test
        PROPERTIES TIMEOUT 180
    )
endif()

find_package(Python3 COMPONENTS Interpreter REQUIRED)
add_test(NAME vaqyron_miner_python_native_parity
    COMMAND "${Python3_EXECUTABLE}"
        "${CMAKE_CURRENT_SOURCE_DIR}/../tests/test_native_parity.py")
set_tests_properties(
    vaqyron_miner_offline_self_test
    vaqyron_miner_python_native_parity
    PROPERTIES TIMEOUT 15
)
set_tests_properties(
    vaqyron_miner_python_native_parity
    PROPERTIES ENVIRONMENT "VAQYRON_MINER_OFFLINE_EXE=$<TARGET_FILE:vaqyron-miner-offline>"
)
add_test(NAME vaqyron_miner_worker_offline_self_test
    COMMAND vaqyron-miner-worker-offline-self-test)
set_tests_properties(
    vaqyron_miner_worker_offline_self_test
    PROPERTIES TIMEOUT 120
)
