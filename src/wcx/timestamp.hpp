#pragma once
#include <windows.h>
#include <cstdint>

namespace wcx {
// Number of 100 ns intervals between 0001-01-01 and 1601-01-01 (the FILETIME epoch).
inline constexpr std::uint64_t filetime_epoch_delta = 504911232000000000ULL;

// Encodes an already-local wall-clock time into the WCX DOS FileTime bitfield:
// (year-1980)<<25 | month<<21 | day<<16 | hour<<11 | minute<<5 | second/2.
inline std::uint32_t dos_from_system_time(const SYSTEMTIME& st) noexcept {
    if (st.wYear < 1980 || st.wYear > 2107) return 0;
    return (static_cast<std::uint32_t>(st.wYear - 1980) << 25)
         | (static_cast<std::uint32_t>(st.wMonth) << 21)
         | (static_cast<std::uint32_t>(st.wDay) << 16)
         | (static_cast<std::uint32_t>(st.wHour) << 11)
         | (static_cast<std::uint32_t>(st.wMinute) << 5)
         | (static_cast<std::uint32_t>(st.wSecond) / 2);
}

// A 1C timestamp: 100 us intervals since 0001-01-01, stored as a local wall-clock
// time. Decode it without a timezone shift so it matches what 1C displays.
inline std::uint32_t dos_from_dt(std::uint64_t dt_100us) noexcept {
    if (dt_100us == 0 || dt_100us > UINT64_MAX / 1000) return 0;
    const auto ft_100ns = dt_100us * 1000 - filetime_epoch_delta;
    const FILETIME ft{static_cast<DWORD>(ft_100ns), static_cast<DWORD>(ft_100ns >> 32)};
    SYSTEMTIME st{};
    if (!FileTimeToSystemTime(&ft, &st)) return 0;
    return dos_from_system_time(st);
}

// The archive's own last-write time is a UTC FILETIME; show it in local time.
inline std::uint32_t dos_from_filetime(const FILETIME& utc) noexcept {
    FILETIME local{};
    if (!FileTimeToLocalFileTime(&utc, &local)) return 0;
    SYSTEMTIME st{};
    if (!FileTimeToSystemTime(&local, &st)) return 0;
    return dos_from_system_time(st);
}
}
