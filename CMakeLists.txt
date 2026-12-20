cmake_minimum_required(VERSION 3.21) # the first version that knows C17
project(netsentry LANGUAGES C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

option(NETSENTRY_SANITIZE "Build with AddressSanitizer and UBSan" OFF)
option(NETSENTRY_FUZZ "Build the libFuzzer target (needs LLVM Clang)" OFF)

add_compile_options(-Wall -Wextra -Werror)
# With strict C17, glibc hides the POSIX and BSD names that we and pcap.h use.
add_compile_definitions(_DEFAULT_SOURCE)
if(NETSENTRY_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all
                      -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

# Everything except main, so that the tests can link it without libpcap.
add_library(netsentry_core STATIC
  src/packet.c
  src/dns.c
  src/table.c
  src/detect.c
  src/options.c
  src/output.c
)
target_include_directories(netsentry_core PUBLIC src)

find_path(PCAP_INCLUDE_DIR pcap/pcap.h REQUIRED)
find_library(PCAP_LIBRARY pcap REQUIRED)
add_executable(netsentry src/main.c)
target_include_directories(netsentry PRIVATE ${PCAP_INCLUDE_DIR})
target_link_libraries(netsentry PRIVATE netsentry_core ${PCAP_LIBRARY})

enable_testing()

function(add_unit_test name)
  add_executable(${name} tests/${name}.c ${ARGN})
  target_link_libraries(${name} PRIVATE netsentry_core)
  add_test(NAME ${name} COMMAND ${name})
  set_tests_properties(${name} PROPERTIES TIMEOUT 60)
endfunction()

add_unit_test(test_packet)
add_unit_test(test_dns)
add_unit_test(test_table)
add_unit_test(test_detect)
add_unit_test(test_output)
add_unit_test(test_mutation fuzz/fuzz_packet.c)

# netsentry itself, but linked with a stand-in for libpcap.
add_executable(netsentry_fake_live src/main.c tests/fake_pcap.c)
target_include_directories(netsentry_fake_live PRIVATE ${PCAP_INCLUDE_DIR})
target_link_libraries(netsentry_fake_live PRIVATE netsentry_core)

find_package(Python3 REQUIRED COMPONENTS Interpreter)
set(CAPTURES ${CMAKE_BINARY_DIR}/captures)
add_test(NAME make_captures
  COMMAND Python3::Interpreter ${CMAKE_SOURCE_DIR}/tests/make_captures.py
          ${CAPTURES})
add_test(NAME test_end_to_end
  COMMAND Python3::Interpreter ${CMAKE_SOURCE_DIR}/tests/test_end_to_end.py
          $<TARGET_FILE:netsentry> ${CAPTURES}
          $<TARGET_FILE:netsentry_fake_live>)
set_tests_properties(make_captures PROPERTIES FIXTURES_SETUP captures)
set_tests_properties(test_end_to_end PROPERTIES FIXTURES_REQUIRED captures)

if(NETSENTRY_FUZZ)
  include(CheckCSourceCompiles)
  set(CMAKE_REQUIRED_FLAGS -fsanitize=fuzzer)
  check_c_source_compiles("
    #include <stddef.h>
    #include <stdint.h>
    int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
    int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
    { (void)data; (void)size; return 0; }" HAVE_LIBFUZZER)
  unset(CMAKE_REQUIRED_FLAGS)
  if(NOT HAVE_LIBFUZZER)
    message(FATAL_ERROR "This compiler has no libFuzzer. Use LLVM Clang; "
                        "Apple's does not include it.")
  endif()
  # Built from the sources, not the library, so the parser is instrumented.
  add_executable(fuzz_packet fuzz/fuzz_packet.c src/packet.c src/dns.c)
  target_include_directories(fuzz_packet PRIVATE src)
  target_compile_options(fuzz_packet PRIVATE
    -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all)
  target_link_options(fuzz_packet PRIVATE -fsanitize=fuzzer,address,undefined)
endif()
