list(TRANSFORM BENCH_SOURCES PREPEND ../ OUTPUT_VARIABLE BENCH_SOURCE_FULLPATHS)
list(TRANSFORM FIPS_BENCH_SOURCES PREPEND ../ OUTPUT_VARIABLE FIPS_BENCH_SOURCE_FULLPATHS)
add_library(bench_main main.cc)
target_link_libraries(bench_main crypto benchmark::benchmark)
set_target_properties(
  bench_main
  PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES)

add_executable(bench ${BENCH_SOURCE_FULLPATHS})
target_link_libraries(
  bench
  ssl pki crypto
  bench_main
  benchmark::benchmark)
set_target_properties(
  bench
  PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES)
if(FIPS)
  target_sources(bench ${FIPS_BENCH_SOURCE_FULLPATHS})
endif()