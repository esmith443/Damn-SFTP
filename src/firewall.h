#pragma once
#include <windows.h>
#include <string>

class FirewallRule {
public:
    ~FirewallRule() { close(); }
    bool open(HWND owner, uint16_t port, std::wstring& error);
    bool close();
    bool active() const { return helper_ != nullptr; }

private:
    void release();
    HANDLE helper_ = nullptr, stop_ = nullptr, ready_ = nullptr;
    std::wstring tempCopy_;
};

bool onPublicNetwork();
bool firewallBlocksThisProgram();

bool runFirewallHelper(int& exitCode);
