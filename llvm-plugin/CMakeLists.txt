cmake_minimum_required(VERSION 3.16)
project(AgentGenInstrumentation LANGUAGES C CXX)

find_package(LLVM REQUIRED CONFIG)
if(NOT (LLVM_VERSION_MAJOR EQUAL 17 OR LLVM_VERSION_MAJOR EQUAL 20))
  message(FATAL_ERROR "AgentGen instrumentation supports LLVM 17 and 20 (found ${LLVM_PACKAGE_VERSION})")
endif()
message(STATUS "Building AgentGen pass with LLVM ${LLVM_PACKAGE_VERSION}")

add_library(AgentGenInstrumentation MODULE src/MyInstrumentationPass.cpp)
target_include_directories(AgentGenInstrumentation PRIVATE
  ${LLVM_INCLUDE_DIRS}
  ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_definitions(AgentGenInstrumentation PRIVATE ${LLVM_DEFINITIONS})
target_compile_features(AgentGenInstrumentation PRIVATE cxx_std_17)
set_target_properties(AgentGenInstrumentation PROPERTIES
  PREFIX "lib"
  CXX_VISIBILITY_PRESET default
  VISIBILITY_INLINES_HIDDEN OFF)

if(TARGET LLVM)
  target_link_libraries(AgentGenInstrumentation PRIVATE LLVM)
else()
  llvm_map_components_to_libnames(LLVM_LIBS
    Analysis BitWriter Core Demangle MC Support TargetParser TransformUtils ProfileData)
  target_link_libraries(AgentGenInstrumentation PRIVATE ${LLVM_LIBS})
endif()
