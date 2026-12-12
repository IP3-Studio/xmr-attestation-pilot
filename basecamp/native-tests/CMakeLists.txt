cmake_minimum_required(VERSION 3.16)
project(XmrAttestationAlphaBackendTests LANGUAGES CXX)

# The backend's own logic, outside Basecamp (spec/APP-v1-alpha.md section 8,
# "Backend native tests"): pilot_protocol and pilot_bridge are built from the
# same sources the module uses, and the bridge is driven against the fake pilot.
# Built and run by `nix build .#backend-tests -L` (flake.nix).

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)

find_package(Qt6 REQUIRED COMPONENTS Core Test)

set(BACKEND_SRC ${CMAKE_CURRENT_SOURCE_DIR}/../src)
set(FAKE_PILOT ${CMAKE_CURRENT_SOURCE_DIR}/../fake-pilot/xmr-pilot-fake)

enable_testing()

add_executable(test_pilot_protocol
    test_pilot_protocol.cpp
    ${BACKEND_SRC}/pilot_protocol.h
    ${BACKEND_SRC}/pilot_protocol.cpp)
target_include_directories(test_pilot_protocol PRIVATE ${BACKEND_SRC})
target_link_libraries(test_pilot_protocol PRIVATE Qt6::Core Qt6::Test)
target_compile_options(test_pilot_protocol PRIVATE -Wall -Wextra)
add_test(NAME pilot_protocol COMMAND test_pilot_protocol)

add_executable(test_pilot_bridge
    test_pilot_bridge.cpp
    ${BACKEND_SRC}/pilot_protocol.h
    ${BACKEND_SRC}/pilot_protocol.cpp
    ${BACKEND_SRC}/pilot_bridge.h
    ${BACKEND_SRC}/pilot_bridge.cpp)
target_include_directories(test_pilot_bridge PRIVATE ${BACKEND_SRC})
target_link_libraries(test_pilot_bridge PRIVATE Qt6::Core Qt6::Test)
target_compile_options(test_pilot_bridge PRIVATE -Wall -Wextra)
# XMR_TEST_FAKE_PILOT in the environment wins (a copy with a patched shebang).
target_compile_definitions(test_pilot_bridge PRIVATE XMR_FAKE_PILOT_DEFAULT="${FAKE_PILOT}")
add_test(NAME pilot_bridge COMMAND test_pilot_bridge)
set_tests_properties(pilot_bridge PROPERTIES TIMEOUT 300)
