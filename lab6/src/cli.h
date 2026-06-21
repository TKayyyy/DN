#pragma once

#include <string>
#include <vector>

namespace cli {

int run(const std::vector<std::string>& args);
void printUsage();

} // namespace cli
