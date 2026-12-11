cmake_minimum_required(VERSION 3.16)
project(pqraka C)
set(CMAKE_C_STANDARD 11)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()
add_compile_options(-Wall -Wextra)

find_package(OpenSSL REQUIRED)
# liboqs: pass -DCMAKE_PREFIX_PATH=$HOME/tools/oqs-full. Built static with OQS_USE_OPENSSL=OFF so
# ML-KEM and the SHA-256 under HKDF are liboqs code; it is linked into libpqraka and not re-exported.
find_package(liboqs REQUIRED)

add_library(pqraka SHARED src/pqraka.c)
target_include_directories(pqraka PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(pqraka PRIVATE OQS::oqs PUBLIC OpenSSL::Crypto)
target_include_directories(pqraka PRIVATE $<TARGET_PROPERTY:OQS::oqs,INTERFACE_INCLUDE_DIRECTORIES>)
target_link_options(pqraka PRIVATE -Wl,--exclude-libs,ALL)

add_executable(test_pqraka test/test_pqraka.c)
target_link_libraries(test_pqraka pqraka)

add_executable(bench_pqraka bench/bench_pqraka.c)
target_link_libraries(bench_pqraka pqraka OQS::oqs)

add_executable(pqraka_keygen tools/pqraka_keygen.c)
target_link_libraries(pqraka_keygen pqraka)

enable_testing()
add_test(NAME pqraka COMMAND test_pqraka)

install(TARGETS pqraka LIBRARY DESTINATION lib)
install(TARGETS pqraka_keygen bench_pqraka RUNTIME DESTINATION bin)
install(FILES include/pqraka.h DESTINATION include)
configure_file(pqraka.pc.in pqraka.pc @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/pqraka.pc DESTINATION lib/pkgconfig)

# KEM / SUCI-scheme suite (WiSec'22-style table); needs liboqs with all KEMs enabled
add_executable(kem_suite bench/kem_suite.c)
target_link_libraries(kem_suite pqraka OQS::oqs OpenSSL::Crypto pthread)
