# A program with a window on GiraffaDesktop.
cmake_minimum_required(VERSION 3.28)
project(hello_window LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 20)

find_package(Giraffa REQUIRED)

add_executable(hello_window main.cxx)
target_link_libraries(hello_window PRIVATE Giraffa::libdisplay)
