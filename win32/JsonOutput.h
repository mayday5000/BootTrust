#pragma once
// BootTrust Toolkit — win32/JsonOutput.h
//
// Zero-dependency header-only JSON emitter for Win32 diagnostic tools.
// Portable across MSVC (/std:c++17 /W3) and MinGW-w64 (-std=c++17 -Wall -Wextra).

#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

namespace btt {

inline std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return std::string();
    int needed = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()),
                                     nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return std::string();
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()),
                        &out[0], needed, nullptr, nullptr);
    return out;
}

inline std::string JsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

inline std::string BytesToHex(const BYTE* data, size_t len) {
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; i++) {
        out.push_back(kHex[(data[i] >> 4) & 0x0F]);
        out.push_back(kHex[data[i] & 0x0F]);
    }
    return out;
}

class JsonWriter {
public:
    void BeginObject() {
        BeforeValue();
        ss_ << "{";
        stack_.push_back({true, false});
    }
    void EndObject() {
        if (!stack_.empty()) stack_.pop_back();
        ss_ << "}";
    }
    void BeginArray() {
        BeforeValue();
        ss_ << "[";
        stack_.push_back({false, false});
    }
    void EndArray() {
        if (!stack_.empty()) stack_.pop_back();
        ss_ << "]";
    }
    void Key(const std::string& k) {
        if (!stack_.empty() && stack_.back().hasItem) {
            ss_ << ",";
        }
        ss_ << "\"" << JsonEscape(k) << "\":";
        expectValue_ = true;
    }
    void Str(const std::string& v) {
        BeforeValue();
        ss_ << "\"" << JsonEscape(v) << "\"";
    }
    void WStr(const std::wstring& v) {
        Str(WideToUtf8(v));
    }
    void Bool(bool v) {
        BeforeValue();
        ss_ << (v ? "true" : "false");
    }
    void Int(int64_t v) {
        BeforeValue();
        ss_ << v;
    }
    void Uint(uint64_t v) {
        BeforeValue();
        ss_ << v;
    }
    void Null() {
        BeforeValue();
        ss_ << "null";
    }
    std::string Build() const {
        return ss_.str();
    }

private:
    struct Frame {
        bool isObject;
        bool hasItem;
    };
    void BeforeValue() {
        if (expectValue_) {
            expectValue_ = false;
            if (!stack_.empty()) stack_.back().hasItem = true;
            return;
        }
        if (!stack_.empty()) {
            if (stack_.back().hasItem) ss_ << ",";
            stack_.back().hasItem = true;
        }
    }
    std::ostringstream ss_;
    std::vector<Frame> stack_;
    bool expectValue_ = false;
};

} // namespace btt
