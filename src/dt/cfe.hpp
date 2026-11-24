#pragma once
#include "dt/cf.hpp"
#include <memory>

namespace dt {
using Sha1Digest = std::array<std::uint8_t, 20>;
struct ExtensionRow {
    std::u16string id, name;
    Sha1Digest manifest;
};

class CasCollector {
public:
    CasCollector();
    ~CasCollector();
    CasCollector(const CasCollector&) = delete;
    CasCollector& operator=(const CasCollector&) = delete;
    Sink begin(const Entry& entry, std::size_t index);
    void end();
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    friend std::optional<CfSelection> select_cfe(const std::vector<Entry>&, const CasCollector&, const ExtensionRow&, bool, std::size_t*);
};
std::optional<CfSelection> select_cfe(const std::vector<Entry>& entries, const CasCollector& cas,
                                      const ExtensionRow& extension, bool saved, std::size_t* remaining_work = nullptr);
}
