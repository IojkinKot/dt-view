#pragma once
#include <windows.h>
#include <cstddef>

namespace wcx {
// Read-only subset of the Total Commander WCX SDK 2.21 SE.
// https://ghisler.github.io/WCX-SDK/header_for_c.htm
constexpr int E_END_ARCHIVE = 10, E_NO_MEMORY = 11, E_BAD_ARCHIVE = 13,
    E_UNKNOWN_FORMAT = 14, E_EOPEN = 15, E_ECREATE = 16, E_EREAD = 18,
    E_EWRITE = 19, E_SMALL_BUF = 20, E_EABORTED = 21, E_TOO_MANY_FILES = 23,
    E_NOT_SUPPORTED = 24;
constexpr int PK_OM_LIST = 0, PK_OM_EXTRACT = 1;
constexpr int PK_SKIP = 0, PK_TEST = 1, PK_EXTRACT = 2;
constexpr int PK_CAPS_BY_CONTENT = 64;

#pragma pack(push, 8)
struct tOpenArchiveData {
    char* ArcName;
    int OpenMode, OpenResult;
    char* CmtBuf;
    int CmtBufSize, CmtSize, CmtState;
};
struct tHeaderData {
    char ArcName[260], FileName[260];
    int Flags, PackSize, UnpSize, HostOS, FileCRC, FileTime, UnpVer, Method, FileAttr;
    char* CmtBuf;
    int CmtBufSize, CmtSize, CmtState;
};
struct tHeaderDataEx {
    char ArcName[1024], FileName[1024];
    int Flags;
    unsigned int PackSize, PackSizeHigh, UnpSize, UnpSizeHigh;
    int HostOS, FileCRC, FileTime, UnpVer, Method, FileAttr;
    char* CmtBuf;
    int CmtBufSize, CmtSize, CmtState;
    char Reserved[1024];
};
struct tOpenArchiveDataW {
    WCHAR* ArcName;
    int OpenMode, OpenResult;
    WCHAR* CmtBuf;
    int CmtBufSize, CmtSize, CmtState;
};
struct tHeaderDataExW {
    WCHAR ArcName[1024], FileName[1024];
    int Flags;
    unsigned int PackSize, PackSizeHigh, UnpSize, UnpSizeHigh;
    int HostOS, FileCRC, FileTime, UnpVer, Method, FileAttr;
    char* CmtBuf;
    int CmtBufSize, CmtSize, CmtState;
    char Reserved[1024];
};
#pragma pack(pop)
using tChangeVolProc = int (WINAPI*)(char*, int);
using tProcessDataProc = int (WINAPI*)(char*, int);
using tChangeVolProcW = int (WINAPI*)(WCHAR*, int);
using tProcessDataProcW = int (WINAPI*)(WCHAR*, int);

static_assert(sizeof(WCHAR) == 2 && sizeof(int) == 4);
static_assert(sizeof(tOpenArchiveData) == (sizeof(void*) == 8 ? 40 : 28));
static_assert(offsetof(tHeaderData, CmtBuf) == (sizeof(void*) == 8 ? 560 : 556));
static_assert(sizeof(tHeaderData) == (sizeof(void*) == 8 ? 584 : 572));
static_assert(offsetof(tHeaderDataEx, UnpSize) == 2060);
static_assert(sizeof(tHeaderDataEx) == (sizeof(void*) == 8 ? 3144 : 3132));
static_assert(sizeof(tOpenArchiveDataW) == (sizeof(void*) == 8 ? 40 : 28));
static_assert(offsetof(tHeaderDataExW, UnpSize) == 4108);
static_assert(offsetof(tHeaderDataExW, CmtBuf) == (sizeof(void*) == 8 ? 4144 : 4140));
static_assert(sizeof(tHeaderDataExW) == (sizeof(void*) == 8 ? 5192 : 5180));
}

extern "C" {
HANDLE WINAPI OpenArchiveW(wcx::tOpenArchiveDataW*) noexcept;
int WINAPI ReadHeaderExW(HANDLE, wcx::tHeaderDataExW*) noexcept;
int WINAPI ProcessFileW(HANDLE, int, WCHAR*, WCHAR*) noexcept;
int WINAPI CloseArchive(HANDLE) noexcept;
void WINAPI SetChangeVolProcW(HANDLE, wcx::tChangeVolProcW) noexcept;
void WINAPI SetProcessDataProcW(HANDLE, wcx::tProcessDataProcW) noexcept;
int WINAPI GetPackerCaps() noexcept;
BOOL WINAPI CanYouHandleThisFileW(WCHAR*) noexcept;
HANDLE WINAPI OpenArchive(wcx::tOpenArchiveData*) noexcept;
int WINAPI ReadHeader(HANDLE, wcx::tHeaderData*) noexcept;
int WINAPI ReadHeaderEx(HANDLE, wcx::tHeaderDataEx*) noexcept;
int WINAPI ProcessFile(HANDLE, int, char*, char*) noexcept;
void WINAPI SetChangeVolProc(HANDLE, wcx::tChangeVolProc) noexcept;
void WINAPI SetProcessDataProc(HANDLE, wcx::tProcessDataProc) noexcept;
BOOL WINAPI CanYouHandleThisFile(char*) noexcept;
}
