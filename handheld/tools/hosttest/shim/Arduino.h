// Host-Shim: nur so viel Arduino, wie paul_crypto/paul_proto/selftest brauchen
#pragma once
#include <cstdint>
#include <cstring>
#include <string>
#include <algorithm>
#include <cmath>
using std::max; using std::min;
#define constrain(x,a,b) ((x)<(a)?(a):((x)>(b)?(b):(x)))
class String : public std::string {
 public:
  String() {}
  String(const char *s) : std::string(s) {}
  String(const std::string &s) : std::string(s) {}
  String operator+(const char *s) const { return String(std::string(*this) + s); }
  friend String operator+(const char *a, const String &b) { return String(std::string(a) + std::string(b)); }
};
