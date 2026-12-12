# Provides nlohmann_json::nlohmann_json from the pinned single header in
# NLOHMANN_JSON_INCLUDE_DIR, for MLSpp's find_package(nlohmann_json).
if(NOT EXISTS "${NLOHMANN_JSON_INCLUDE_DIR}/nlohmann/json.hpp")
  message(FATAL_ERROR
    "${NLOHMANN_JSON_INCLUDE_DIR}/nlohmann/json.hpp is missing: run scripts/fetch-test-vectors.sh")
endif()
if(NOT TARGET nlohmann_json::nlohmann_json)
  add_library(nlohmann_json::nlohmann_json INTERFACE IMPORTED)
  set_target_properties(nlohmann_json::nlohmann_json PROPERTIES
    INTERFACE_INCLUDE_DIRECTORIES "${NLOHMANN_JSON_INCLUDE_DIR}")
endif()
set(nlohmann_json_FOUND TRUE)
