add_executable(test_aes_core test_aes_core.cpp)
target_link_libraries(test_aes_core PRIVATE aes128_ctr_core)
add_test(NAME test_aes_core COMMAND test_aes_core)

add_executable(test_ctr_mode test_ctr_mode.cpp)
target_link_libraries(test_ctr_mode PRIVATE aes128_ctr_core)
add_test(NAME test_ctr_mode COMMAND test_ctr_mode)

add_executable(test_negative test_negative.cpp)
target_link_libraries(test_negative PRIVATE aes128_ctr_core)
add_test(NAME test_negative COMMAND test_negative)
