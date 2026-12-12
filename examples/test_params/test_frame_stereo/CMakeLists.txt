cmake_minimum_required(VERSION 3.21)
include($ENV{XMOS_CMAKE_PATH}/xcommon.cmake)
project(test_frame_stereo)

set(APP_HW_TARGET XK-EVK-XU316)
set(XMOS_SANDBOX_DIR ${CMAKE_CURRENT_LIST_DIR}/../../../..)

# One build configuration for each combination of parameters that
# test_params.json gives this test, named as pytest names it
include(${CMAKE_CURRENT_LIST_DIR}/../test_params.cmake)
test_params_configs(configs ${CMAKE_CURRENT_LIST_DIR}/../test_params.json ${PROJECT_NAME})
foreach(config IN LISTS configs)
    set(APP_COMPILER_FLAGS_${config} -O2 -g
                                     -DCHANNELS=${configs_${config}_channels}
                                     -DBITS=${configs_${config}_bits})
endforeach()

XMOS_REGISTER_APP()
