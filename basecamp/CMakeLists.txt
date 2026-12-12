cmake_minimum_required(VERSION 3.14)
project(XmrAttestationAlphaPlugin LANGUAGES CXX)

if(DEFINED ENV{LOGOS_MODULE_BUILDER_ROOT})
    include($ENV{LOGOS_MODULE_BUILDER_ROOT}/cmake/LogosModule.cmake)
else()
    message(FATAL_ERROR "LogosModule.cmake not found. Set LOGOS_MODULE_BUILDER_ROOT.")
endif()

# Derive the module name from metadata.json: the same sources are built again
# as <name>_backend, so nothing here may name the module itself.
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/metadata.json" METADATA_JSON)
# Quoted: CMake would split the document at any ";" in it.
string(JSON MODULE_NAME GET "${METADATA_JSON}" name)

# Universal UI module: the .rep view contract plus the hand-written backend.
# The backend is a thin bridge to xmr-pilot (pilot_bridge) with Qt-only helpers
# (pilot_protocol); QProcess and JSON are in Qt Core, so nothing else is linked.
# native-tests/ builds the same three sources outside Basecamp.
logos_module(
    NAME ${MODULE_NAME}
    REP_FILE src/xmr_attestation_alpha.rep
    SOURCES
        src/xmr_attestation_alpha_backend.h
        src/xmr_attestation_alpha_backend.cpp
        src/pilot_bridge.h
        src/pilot_bridge.cpp
        src/pilot_protocol.h
        src/pilot_protocol.cpp
    INCLUDE_DIRS
        src
)
