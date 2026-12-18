cmake_minimum_required(VERSION 3.22)
project(vaydns C)
set(CMAKE_C_STANDARD 11)
add_library(vaydns SHARED
  jni.c
  ../../../src/client.c
  ../../../src/vaydns.c
  ../../../third_party/kcp/ikcp.c)
target_compile_definitions(vaydns PRIVATE VAY_NO_MAIN)
target_include_directories(vaydns PRIVATE ../../../src ../../../third_party/kcp)
target_compile_options(vaydns PRIVATE -O2 -Wall -Wextra)
find_library(log-lib log)
target_link_libraries(vaydns ${log-lib})
