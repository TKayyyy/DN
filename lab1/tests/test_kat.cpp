#include "kat_runner.h"

int main(int argc, char** argv) {
    if (argc != 2) return 1;
    return kat_runner::runKatFile(argv[1]);
}
