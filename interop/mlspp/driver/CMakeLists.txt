# Builds the MLSpp interop driver against the pinned MLSpp source that
# scripts/fetch-test-vectors.sh puts in testdata/mlspp. Only the libraries
# the driver links (mlspp, hpke, bytes, tls_syntax) are built, with MLSpp's
# tests off; nothing is downloaded.
cmake_minimum_required(VERSION 3.13)
project(mlspp_driver LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(MLSPP_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../testdata/mlspp"
  CACHE PATH "The pinned MLSpp checkout")
set(NLOHMANN_JSON_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../testdata/nlohmann_json"
  CACHE PATH "The directory holding the pinned nlohmann/json.hpp")

# MLSpp looks nlohmann_json up with find_package; the module beside this
# file answers with the pinned header instead of a system package.
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

set(TESTING OFF CACHE BOOL "Build MLSpp's tests" FORCE)
add_subdirectory("${MLSPP_SOURCE_DIR}" mlspp EXCLUDE_FROM_ALL)

add_executable(mlspp_driver driver.cpp)
target_link_libraries(mlspp_driver PRIVATE mlspp)
target_compile_options(mlspp_driver PRIVATE -Wall -Wextra -pedantic -Werror)
