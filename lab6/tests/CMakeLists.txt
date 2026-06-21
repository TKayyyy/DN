add_executable(test_mldsa test_mldsa.cpp)
target_link_libraries(test_mldsa PRIVATE pqtool_core)
add_test(NAME test_mldsa COMMAND test_mldsa)

add_executable(test_mlkem test_mlkem.cpp)
target_link_libraries(test_mlkem PRIVATE pqtool_core)
add_test(NAME test_mlkem COMMAND test_mlkem)

add_executable(test_cert test_cert.cpp)
target_link_libraries(test_cert PRIVATE pqtool_core)
add_test(NAME test_cert COMMAND test_cert)

add_executable(test_batch test_batch.cpp)
target_link_libraries(test_batch PRIVATE pqtool_core)
add_test(NAME test_batch COMMAND test_batch)
