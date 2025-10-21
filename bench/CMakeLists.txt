foreach(benchmark ${BENCH_SOURCES})
  cmake_path(GET benchmark STEM name)
  add_executable(${name} ../${benchmark})
  target_link_libraries(${name} ssl pki crypto benchmark::benchmark_main benchmark::benchmark)
  set_target_properties(
    ${name}
    PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED YES)
endforeach()


if(FIPS)
  foreach(benchmark ${FIPS_BENCH_SOURCES})
    cmake_path(GET benchmark STEM name)
    add_executable(${name} ../${benchmark})
    target_link_libraries(${name} ssl pki crypto benchmark::benchmark_main benchmark::benchmark)
    set_target_properties(
      ${name}
      PROPERTIES
      CXX_STANDARD 17
      CXX_STANDARD_REQUIRED YES)
  endforeach()
endif()