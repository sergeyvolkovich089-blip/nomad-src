# A program of the shell's on Foundation: files, datatypes, the network.
cmake_minimum_required(VERSION 3.28)
project(describe LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 20)

find_package(Giraffa REQUIRED)

add_executable(describe main.cxx)
target_link_libraries(describe PRIVATE Giraffa::foundation)
