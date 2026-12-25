cmake_minimum_required(VERSION 3.16)
project(esca-cloud VERSION 0.1.0 LANGUAGES CXX)

# esca-cloud-client (SDD-21): the board's one connection to the ESCA cloud,
# vn.sparc.esca.Cloud1. Wire protocol: esca-cloud escacloud/protocol.py.

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include(GNUInstallDirs)
find_package(PkgConfig REQUIRED)
find_package(nlohmann_json 3 REQUIRED)
find_package(Threads REQUIRED)
pkg_check_modules(ESCACORE REQUIRED IMPORTED_TARGET esca-core)
pkg_check_modules(OPENSSL REQUIRED IMPORTED_TARGET openssl>=3)

add_compile_options(-Wall -Wextra)

add_library(cloud-logic STATIC
    src/tls.cpp src/identity.cpp src/https.cpp src/queue.cpp src/mqtt.cpp
    src/onboarding.cpp src/router.cpp)
target_include_directories(cloud-logic PUBLIC src)
target_link_libraries(cloud-logic PUBLIC nlohmann_json::nlohmann_json PkgConfig::OPENSSL Threads::Threads)

add_executable(esca-cloud-client src/main.cpp)
target_link_libraries(esca-cloud-client PRIVATE cloud-logic PkgConfig::ESCACORE)
install(TARGETS esca-cloud-client RUNTIME DESTINATION ${CMAKE_INSTALL_SBINDIR})

install(DIRECTORY data/systemd/ DESTINATION ${CMAKE_INSTALL_LIBDIR}/systemd/system)
install(DIRECTORY data/dbus/ DESTINATION ${CMAKE_INSTALL_DATADIR}/dbus-1/system.d)
install(DIRECTORY data/defaults/ DESTINATION ${CMAKE_INSTALL_DATADIR}/esca)

option(ESCA_CLOUD_TESTS "Build the tests" ON)
if(ESCA_CLOUD_TESTS)
    add_executable(cloud-test test/cloud_test.cpp)
    target_link_libraries(cloud-test PRIVATE cloud-logic)
    enable_testing()
    add_test(NAME cloud-test COMMAND cloud-test)
endif()
