cmake_minimum_required(VERSION 3.16)
project(netsentry LANGUAGES C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

option(NETSENTRY_SANITIZE "Build with AddressSanitizer and UBSan" OFF)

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
