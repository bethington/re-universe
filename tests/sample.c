/* Stands in for a game file when testing the Ghidra script. VERSION changes the build. */
#include <windows.h>

__declspec(dllexport) int OpenChest(int id) {
    if (id < 0) OutputDebugStringA("chest is locked");
    return id * 2;
}

__declspec(dllexport) int RollGold(int level) {
    int total = 0;
    for (int i = 0; i < level + VERSION; i++) total += i;
#if VERSION > 1
    if (total > 1000) OutputDebugStringA("too much gold");
#endif
    return total;
}
