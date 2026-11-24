#pragma once
#include "windows/paths.hpp"

namespace dtwin {
void create_directory(const std::filesystem::path& path);
class Spool {
public:
    Spool();
    ~Spool();
    Spool(const Spool&) = delete;
    Spool& operator=(const Spool&) = delete;
    void append(const std::uint8_t* data, std::size_t size);
    void copy(std::uint64_t offset, std::uint64_t size, const dt::Sink& sink) const;
    std::uint64_t size() const noexcept;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
class Output {
public:
    explicit Output(const std::filesystem::path& path);
    ~Output();
    Output(const Output&) = delete;
    Output& operator=(const Output&) = delete;
    void append(const std::uint8_t* data, std::size_t size);
    void commit();
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
