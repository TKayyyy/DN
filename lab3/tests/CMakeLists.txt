add_executable(test_rsa_oaep test_rsa_oaep.cpp)
target_link_libraries(test_rsa_oaep PRIVATE rsatool_core)
add_test(NAME test_rsa_oaep COMMAND test_rsa_oaep)

add_executable(test_hybrid test_hybrid.cpp)
target_link_libraries(test_hybrid PRIVATE rsatool_core)
add_test(NAME test_hybrid COMMAND test_hybrid)

add_executable(test_negative test_negative.cpp)
target_link_libraries(test_negative PRIVATE rsatool_core)
add_test(NAME test_negative COMMAND test_negative)
