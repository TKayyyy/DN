add_executable(test_ecdsa test_ecdsa.cpp)
target_link_libraries(test_ecdsa PRIVATE sigtool_core)
add_test(NAME test_ecdsa COMMAND test_ecdsa)

add_executable(test_rsa_pss test_rsa_pss.cpp)
target_link_libraries(test_rsa_pss PRIVATE sigtool_core)
add_test(NAME test_rsa_pss COMMAND test_rsa_pss)

add_executable(test_batch test_batch.cpp)
target_link_libraries(test_batch PRIVATE sigtool_core)
add_test(NAME test_batch COMMAND test_batch)
