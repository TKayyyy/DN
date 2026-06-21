#pragma once

#include "utils.h"

#include <cstdlib>
#include <filesystem>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>

inline void requireTrue(bool value, const std::string& message) {
    if (!value) {
        throw std::runtime_error(message);
    }
}

inline void requireFalse(bool value, const std::string& message) {
    requireTrue(!value, message);
}

inline std::filesystem::path makeTestDir(const std::string& name) {
    auto dir = std::filesystem::temp_directory_path() / ("lab5_" + name);
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    return dir;
}

inline int runTest(const std::string& name, const std::function<void()>& body) {
    try {
        body();
        std::cout << "[PASS] " << name << '\n';
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "[FAIL] " << name << ": " << ex.what() << '\n';
        return 1;
    }
}
