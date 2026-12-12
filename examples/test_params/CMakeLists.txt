cmake_minimum_required(VERSION 3.21)
include($ENV{XMOS_CMAKE_PATH}/xcommon.cmake)
project(example_test_params)

# Every directory test_*/ with a CMakeLists.txt is a test application, so a new
# test needs no entry here. The applications are left out of "all": a run uses
# some of the configurations, and each test builds the one it is about to run.
file(GLOB test_apps RELATIVE ${CMAKE_CURRENT_LIST_DIR} CONFIGURE_DEPENDS
     ${CMAKE_CURRENT_LIST_DIR}/test_*/CMakeLists.txt)
foreach(test_app IN LISTS test_apps)
    get_filename_component(test ${test_app} DIRECTORY)
    add_subdirectory(${test} EXCLUDE_FROM_ALL)
endforeach()
