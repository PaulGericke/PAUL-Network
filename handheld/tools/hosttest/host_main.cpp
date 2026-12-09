#include <cstdio>
#include "Arduino.h"
bool runSelfTest(String &log);
int main() { String log; bool ok = runSelfTest(log); printf("%s%s\n", log.c_str(), ok ? "ALL OK" : "FAILED"); return ok ? 0 : 1; }
