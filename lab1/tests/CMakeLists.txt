add_executable(test_kat test_kat.cpp)
target_link_libraries(test_kat PRIVATE aestool_core)
foreach(vector_name nist_ecb nist_cbc nist_cfb nist_ofb nist_ctr nist_xts nist_gcm nist_ccm)
    add_test(
        NAME test_kat_${vector_name}
        COMMAND test_kat ${CMAKE_CURRENT_SOURCE_DIR}/vectors/${vector_name}.json
    )
endforeach()

add_executable(test_negative test_negative.cpp)
target_link_libraries(test_negative PRIVATE aestool_core)
add_test(NAME test_negative COMMAND test_negative)
