#include <jni.h>
#include <android/log.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/**
 * APKShield Native C++ Shield (4 ABI: arm64-v8a, armeabi-v7a, x86_64, x86)
 * - 100% bebas dependensi STL (ukuran super ringan, ~15-25 KB per ABI)
 * - Seluruh string indikator dienkripsi pada waktu kompilasi (compile-time XOR)
 * - Membaca /proc/* dan memeriksa IO redirect menggunakan raw Linux syscall langsung
 *   ke kernel (kebal terhadap Java hook maupun hook libc open/openat/fopen)
 * - Registrasi JNI dinamis (RegisterNatives) agar kompatibel dengan paket acak per-build
 */

namespace {

// Flag fitur yang dikirim dari Java Stub (<pkg>.NC)
constexpr jint FLAG_ANTI_DEBUG       = (1 << 0);
constexpr jint FLAG_ANTI_HOOK_FRIDA  = (1 << 1);
constexpr jint FLAG_ANTI_IO_REDIRECT = (1 << 2);
constexpr jint FLAG_ANTI_SIGKILL_MEM = (1 << 3);
constexpr jint FLAG_SILENT_MODE      = (1 << 4);

// =========================================================================
// 1. ENKRIPSI STRING COMPILE-TIME (ANTI-STRINGS / HEX VIEWER DI MT MANAGER)
// =========================================================================

template <size_t N, uint8_t K>
struct ObfStr {
    uint8_t data[N];

    constexpr ObfStr(const char (&str)[N]) : data{} {
        for (size_t i = 0; i < N; ++i) {
            data[i] = static_cast<uint8_t>(str[i]) ^
                      static_cast<uint8_t>((K + i * 31u) & 0xFFu);
        }
    }

    inline void decode(char* out) const {
        const volatile uint8_t* ptr = data;
        for (size_t i = 0; i < N; ++i) {
            out[i] = static_cast<char>(
                    ptr[i] ^ static_cast<uint8_t>((K + i * 31u) & 0xFFu));
        }
        out[N - 1] = '\0';
    }
};

#define DEC_STR(buf, lit, key)                                          \
    char buf[sizeof(lit)];                                              \
    do {                                                                \
        static constexpr ObfStr<sizeof(lit), (key)> _os_##buf(lit);     \
        _os_##buf.decode(buf);                                          \
    } while (0)

// =========================================================================
// 2. RAW LINUX SYSCALL WRAPPERS (PORTABEL 4 ABI, KEBAL HOOK LIBC)
// =========================================================================

inline int raw_openat_ro(const char* path) {
    return static_cast<int>(syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0));
}

inline ssize_t raw_read(int fd, void* buf, size_t count) {
    return static_cast<ssize_t>(syscall(SYS_read, fd, buf, count));
}

inline void raw_close(int fd) {
    if (fd >= 0) {
        syscall(SYS_close, fd);
    }
}

inline ssize_t raw_readlinkat(const char* path, char* buf, size_t bufsz) {
    return static_cast<ssize_t>(syscall(SYS_readlinkat, AT_FDCWD, path, buf, bufsz));
}

inline pid_t raw_getpid() {
    return static_cast<pid_t>(syscall(SYS_getpid));
}

[[noreturn]] void raw_terminate(bool silent, const char* reason) {
    if (!silent && reason != nullptr) {
        DEC_STR(tag, "APKShield", 0x3A);
        __android_log_print(ANDROID_LOG_ERROR, tag, "Native Shield triggered: %s", reason);
    }
    pid_t pid = raw_getpid();
    syscall(SYS_kill, pid, SIGKILL);
    syscall(SYS_exit_group, 1);
    __builtin_trap();
}

// =========================================================================
// 3. UTILITAS PENCOCOKAN TEKS TANPA HEAP / STL
// =========================================================================

inline char to_lower_ascii(char c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}

bool contains_icase(const char* hay, size_t hayLen, const char* needle) {
    size_t nLen = strlen(needle);
    if (nLen == 0 || hayLen < nLen) {
        return false;
    }
    size_t limit = hayLen - nLen;
    for (size_t i = 0; i <= limit; ++i) {
        size_t j = 0;
        while (j < nLen && to_lower_ascii(hay[i + j]) == to_lower_ascii(needle[j])) {
            ++j;
        }
        if (j == nLen) {
            return true;
        }
    }
    return false;
}

bool starts_with_icase(const char* str, const char* prefix) {
    while (*prefix) {
        if (*str == '\0' || to_lower_ascii(*str) != to_lower_ascii(*prefix)) {
            return false;
        }
        ++str;
        ++prefix;
    }
    return true;
}

ssize_t read_small_proc_file(const char* path, char* outBuf, size_t outCap) {
    if (outCap < 2) return -1;
    int fd = raw_openat_ro(path);
    if (fd < 0) return -1;
    size_t total = 0;
    while (total + 1 < outCap) {
        ssize_t n = raw_read(fd, outBuf + total, outCap - 1 - total);
        if (n <= 0) break;
        total += static_cast<size_t>(n);
    }
    raw_close(fd);
    outBuf[total] = '\0';
    return static_cast<ssize_t>(total);
}

// =========================================================================
// 4. LAPIS 1: NATIVE ANTI-DEBUG & ANTI-PTRACE (RAW SYSCALL)
// =========================================================================

bool check_native_debug() {
    // A. Baca /proc/self/status -> cek TracerPid > 0
    DEC_STR(pStatus, "/proc/self/status", 0x41);
    DEC_STR(kTracer, "TracerPid:", 0x52);
    char buf[4096];
    ssize_t n = read_small_proc_file(pStatus, buf, sizeof(buf));
    if (n > 0) {
        const char* p = strstr(buf, kTracer);
        if (p != nullptr) {
            p += strlen(kTracer);
            while (*p == ' ' || *p == '\t') ++p;
            long tracerPid = strtol(p, nullptr, 10);
            if (tracerPid > 0 && tracerPid != static_cast<long>(raw_getpid())) {
                return true;
            }
        }
    }

    // B. Baca /proc/self/wchan -> cek ptrace_stop
    DEC_STR(pWchan, "/proc/self/wchan", 0x63);
    DEC_STR(kPtraceStop, "ptrace_stop", 0x74);
    char wbuf[128];
    ssize_t wn = read_small_proc_file(pWchan, wbuf, sizeof(wbuf));
    if (wn > 0 && contains_icase(wbuf, static_cast<size_t>(wn), kPtraceStop)) {
        return true;
    }
    return false;
}

// =========================================================================
// 5. LAPIS 2 & 4: PEMINDAIAN /proc/self/maps, THREAD FRIDA, & PORT FRIDA
// =========================================================================

bool scan_chunk_hook_keywords(const char* data, size_t len) {
    DEC_STR(k1, "frida-agent", 0x11);
    DEC_STR(k2, "frida-gadget", 0x12);
    DEC_STR(k3, "libfrida", 0x13);
    DEC_STR(k4, "linjector", 0x14);
    DEC_STR(k5, "liblsposed", 0x15);
    DEC_STR(k6, "liblspd", 0x16);
    DEC_STR(k7, "edxposed", 0x17);
    DEC_STR(k8, "libxposed", 0x18);
    DEC_STR(k9, "libdobby", 0x19);
    DEC_STR(k10, "libwhale", 0x1A);
    DEC_STR(k11, "libsandhook", 0x1B);
    DEC_STR(k12, "libpine", 0x1C);
    DEC_STR(k13, "libsubstrate", 0x1D);
    DEC_STR(k14, "/data/local/tmp/", 0x1E);

    return contains_icase(data, len, k1)
        || contains_icase(data, len, k2)
        || contains_icase(data, len, k3)
        || contains_icase(data, len, k4)
        || contains_icase(data, len, k5)
        || contains_icase(data, len, k6)
        || contains_icase(data, len, k7)
        || contains_icase(data, len, k8)
        || contains_icase(data, len, k9)
        || contains_icase(data, len, k10)
        || contains_icase(data, len, k11)
        || contains_icase(data, len, k12)
        || contains_icase(data, len, k13)
        || contains_icase(data, len, k14);
}

bool scan_chunk_sigkill_keywords(const char* data, size_t len) {
    DEC_STR(s1, "/libsignaturekiller.so", 0x21);
    DEC_STR(s2, "/libsigkiller.so", 0x22);
    DEC_STR(s3, "/libmt.so", 0x23);
    DEC_STR(s4, "/libnp.so", 0x24);
    DEC_STR(s5, "/libpmshook.so", 0x25);
    DEC_STR(s6, "/libapkkiller.so", 0x26);
    DEC_STR(s7, "/libbinmt.so", 0x27);
    DEC_STR(s8, "/libnpmanager.so", 0x28);

    return contains_icase(data, len, s1)
        || contains_icase(data, len, s2)
        || contains_icase(data, len, s3)
        || contains_icase(data, len, s4)
        || contains_icase(data, len, s5)
        || contains_icase(data, len, s6)
        || contains_icase(data, len, s7)
        || contains_icase(data, len, s8);
}

bool scan_proc_maps_raw(bool checkHook, bool checkSigKill) {
    if (!checkHook && !checkSigKill) return false;
    DEC_STR(pMaps, "/proc/self/maps", 0x85);
    int fd = raw_openat_ro(pMaps);
    if (fd < 0) return false;

    constexpr size_t OVERLAP = 128;
    constexpr size_t CHUNK = 4096;
    char buf[OVERLAP + CHUNK + 1];
    size_t carry = 0;
    bool detected = false;

    while (true) {
        ssize_t r = raw_read(fd, buf + carry, CHUNK);
        if (r <= 0) break;
        size_t total = carry + static_cast<size_t>(r);
        buf[total] = '\0';

        if ((checkHook && scan_chunk_hook_keywords(buf, total)) ||
            (checkSigKill && scan_chunk_sigkill_keywords(buf, total))) {
            detected = true;
            break;
        }

        if (total > OVERLAP) {
            memmove(buf, buf + total - OVERLAP, OVERLAP);
            carry = OVERLAP;
        } else {
            carry = total;
        }
    }

    raw_close(fd);
    return detected;
}

bool check_frida_threads_raw() {
    DEC_STR(pTask, "/proc/self/task", 0x91);
    DEC_STR(sComm, "/comm", 0x92);
    DEC_STR(tGum, "gum-js-loop", 0x93);
    DEC_STR(tPool, "pool-frida", 0x94);
    DEC_STR(tHelp, "frida-helper", 0x95);
    DEC_STR(tGmain, "gmain", 0x96);
    DEC_STR(tGdbus, "gdbus", 0x97);

    DIR* dir = opendir(pTask);
    if (!dir) return false;

    bool hasGmain = false;
    bool hasGdbus = false;
    bool found = false;

    struct dirent* ent;
    while ((ent = readdir(dir)) != nullptr) {
        if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;

        char path[128];
        int len = snprintf(path, sizeof(path), "%s/%s%s", pTask, ent->d_name, sComm);
        if (len <= 0 || static_cast<size_t>(len) >= sizeof(path)) continue;

        char comm[64];
        ssize_t cn = read_small_proc_file(path, comm, sizeof(comm));
        if (cn <= 0) continue;

        while (cn > 0 && (comm[cn - 1] == '\n' || comm[cn - 1] == '\r')) {
            comm[--cn] = '\0';
        }
        size_t ucn = static_cast<size_t>(cn);
        if (contains_icase(comm, ucn, tGum) ||
            contains_icase(comm, ucn, tPool) ||
            contains_icase(comm, ucn, tHelp)) {
            found = true;
            break;
        }
        if (ucn == 5 && starts_with_icase(comm, tGmain)) hasGmain = true;
        if (ucn == 5 && starts_with_icase(comm, tGdbus)) hasGdbus = true;
    }

    closedir(dir);
    return found || (hasGmain && hasGdbus);
}

bool check_frida_ports_raw() {
    DEC_STR(pTcp, "/proc/net/tcp", 0xA1);
    DEC_STR(pTcp6, "/proc/net/tcp6", 0xA2);
    DEC_STR(port1, ":69A2 ", 0xA3);
    DEC_STR(port2, ":69A3 ", 0xA4);
    DEC_STR(stListen, " 0A ", 0xA5);

    const char* files[2] = { pTcp, pTcp6 };
    for (int f = 0; f < 2; ++f) {
        int fd = raw_openat_ro(files[f]);
        if (fd < 0) continue;

        char buf[4096];
        char line[512];
        size_t lineLen = 0;
        bool found = false;

        while (!found) {
            ssize_t r = raw_read(fd, buf, sizeof(buf));
            if (r <= 0) break;
            for (ssize_t i = 0; i < r; ++i) {
                if (buf[i] == '\n') {
                    line[lineLen] = '\0';
                    if ((contains_icase(line, lineLen, port1) ||
                         contains_icase(line, lineLen, port2)) &&
                        contains_icase(line, lineLen, stListen)) {
                        found = true;
                        break;
                    }
                    lineLen = 0;
                } else if (lineLen + 1 < sizeof(line)) {
                    line[lineLen++] = buf[i];
                }
            }
        }
        raw_close(fd);
        if (found) return true;
    }
    return false;
}

// =========================================================================
// 6. LAPIS 3: NATIVE ANTI-IO REDIRECT (MEMBONGKAR MT/NP MANAGER KILLER)
// =========================================================================

bool is_suspicious_apk_realpath(const char* realPath) {
    if (!realPath || realPath[0] == '\0') return false;
    DEC_STR(pUser, "/data/user/", 0xB1);
    DEC_STR(pUserDe, "/data/user_de/", 0xB2);
    DEC_STR(pData, "/data/data/", 0xB3);
    DEC_STR(pStorage, "/storage/", 0xB4);
    DEC_STR(pSdcard, "/sdcard/", 0xB5);
    DEC_STR(pCache, "/cache/", 0xB6);
    DEC_STR(kOrig1, "origin.apk", 0xB7);
    DEC_STR(kOrig2, "orig.apk", 0xB8);
    DEC_STR(kKill, "killer.apk", 0xB9);
    DEC_STR(kMt, "mt_hook", 0xBA);

    if (starts_with_icase(realPath, pUser) ||
        starts_with_icase(realPath, pUserDe) ||
        starts_with_icase(realPath, pData) ||
        starts_with_icase(realPath, pStorage) ||
        starts_with_icase(realPath, pSdcard) ||
        starts_with_icase(realPath, pCache)) {
        return true;
    }

    size_t len = strlen(realPath);
    return contains_icase(realPath, len, kOrig1)
        || contains_icase(realPath, len, kOrig2)
        || contains_icase(realPath, len, kKill)
        || contains_icase(realPath, len, kMt);
}

bool read_fd_kernel_path(int fd, char* outBuf, size_t outCap) {
    DEC_STR(pFdFmt, "/proc/self/fd/%d", 0xBC);
    char linkPath[64];
    int n = snprintf(linkPath, sizeof(linkPath), pFdFmt, fd);
    if (n <= 0 || static_cast<size_t>(n) >= sizeof(linkPath)) return false;

    ssize_t rl = raw_readlinkat(linkPath, outBuf, outCap - 1);
    if (rl <= 0) return false;
    outBuf[rl] = '\0';
    return true;
}

/**
 * Membandingkan file fisik yang dibuka oleh libc open() vs raw SYS_openat():
 * Jika Signature Killer v2/v3 memasang inline hook pada libc open/openat, maka
 * libc open() akan membuka origin.apk palsu, sedangkan raw SYS_openat() membuka
 * base.apk asli -> ketidakcocokan kernel /proc/self/fd langsung terbongkar!
 */
bool check_io_redirect_native(const char* apkPath) {
    if (!apkPath || apkPath[0] == '\0') return false;

    int rawFd = raw_openat_ro(apkPath);
    if (rawFd < 0) return false;

    char rawReal[512];
    bool hasRawReal = read_fd_kernel_path(rawFd, rawReal, sizeof(rawReal));
    raw_close(rawFd);

    if (hasRawReal && is_suspicious_apk_realpath(rawReal)) {
        return true;
    }

    int libcFd = open(apkPath, O_RDONLY | O_CLOEXEC);
    if (libcFd >= 0) {
        char libcReal[512];
        bool hasLibcReal = read_fd_kernel_path(libcFd, libcReal, sizeof(libcReal));
        close(libcFd);

        if (hasLibcReal) {
            if (is_suspicious_apk_realpath(libcReal)) {
                return true;
            }
            if (hasRawReal && strcmp(rawReal, libcReal) != 0) {
                return true;
            }
        }
    }
    return false;
}

// =========================================================================
// 7. TOKEN CHALLENGE-RESPONSE & FUNGSI JNI DINAMIS
// =========================================================================

inline jint compute_expected_token(jint challenge) {
    uint32_t c = static_cast<uint32_t>(challenge);
    uint32_t mixed = ((c ^ 0x5A3C91E7u) + 0x13579BDFu);
    mixed ^= (mixed >> 13);
    return static_cast<jint>(mixed);
}

jint JNICALL native_verify(JNIEnv* env, jclass /*clazz*/, jstring jApkPath, jint flags, jint challenge) {
    bool silent = (flags & FLAG_SILENT_MODE) != 0;

    if ((flags & FLAG_ANTI_DEBUG) != 0) {
        if (check_native_debug()) {
            raw_terminate(silent, "ndbg");
        }
    }

    bool checkHook = (flags & FLAG_ANTI_HOOK_FRIDA) != 0;
    bool checkSigKill = (flags & FLAG_ANTI_SIGKILL_MEM) != 0;
    if (checkHook || checkSigKill) {
        if (scan_proc_maps_raw(checkHook, checkSigKill)) {
            raw_terminate(silent, "nmaps");
        }
    }

    if (checkHook) {
        if (check_frida_threads_raw() || check_frida_ports_raw()) {
            raw_terminate(silent, "nfrida");
        }
    }

    if ((flags & FLAG_ANTI_IO_REDIRECT) != 0 && jApkPath != nullptr) {
        const char* apkPath = env->GetStringUTFChars(jApkPath, nullptr);
        bool redirected = false;
        if (apkPath != nullptr) {
            redirected = check_io_redirect_native(apkPath);
            env->ReleaseStringUTFChars(jApkPath, apkPath);
        }
        if (redirected) {
            raw_terminate(silent, "nredir");
        }
    }

    return compute_expected_token(challenge);
}

jint JNICALL native_ping(JNIEnv* /*env*/, jclass /*clazz*/, jint flags, jint challenge) {
    bool silent = (flags & FLAG_SILENT_MODE) != 0;

    if ((flags & FLAG_ANTI_DEBUG) != 0 && check_native_debug()) {
        raw_terminate(silent, "nwd_dbg");
    }
    if ((flags & FLAG_ANTI_HOOK_FRIDA) != 0) {
        if (scan_proc_maps_raw(true, false) || check_frida_threads_raw()) {
            raw_terminate(silent, "nwd_hook");
        }
    }
    return compute_expected_token(challenge);
}

} // namespace

// =========================================================================
// 8. JNI_OnLoad: REGISTRASI DINAMIS KE KELAS STUB BERPAKET ACAK (<pkg>.NC)
// =========================================================================

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* /*reserved*/) {
    JNIEnv* env = nullptr;
    if (vm == nullptr || vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK || env == nullptr) {
        return JNI_ERR;
    }

    DEC_STR(clsSystem, "java/lang/System", 0xC1);
    DEC_STR(mGetProp, "getProperty", 0xC2);
    DEC_STR(mClearProp, "clearProperty", 0xC3);
    DEC_STR(sigStrStr, "(Ljava/lang/String;)Ljava/lang/String;", 0xC4);
    DEC_STR(propKey, "java.vm.shd.nc", 0xC5);

    jclass sysCls = env->FindClass(clsSystem);
    if (sysCls == nullptr) {
        env->ExceptionClear();
        return JNI_VERSION_1_6;
    }

    jmethodID midGet = env->GetStaticMethodID(sysCls, mGetProp, sigStrStr);
    jmethodID midClear = env->GetStaticMethodID(sysCls, mClearProp, sigStrStr);
    if (midGet == nullptr) {
        env->ExceptionClear();
        env->DeleteLocalRef(sysCls);
        return JNI_VERSION_1_6;
    }

    jstring jKey = env->NewStringUTF(propKey);
    jstring jTargetName = static_cast<jstring>(env->CallStaticObjectMethod(sysCls, midGet, jKey));
    if (midClear != nullptr) {
        jobject cleared = env->CallStaticObjectMethod(sysCls, midClear, jKey);
        if (cleared != nullptr) env->DeleteLocalRef(cleared);
    }
    env->DeleteLocalRef(jKey);
    env->DeleteLocalRef(sysCls);
    if (env->ExceptionCheck()) env->ExceptionClear();

    if (jTargetName != nullptr) {
        const char* rawName = env->GetStringUTFChars(jTargetName, nullptr);
        if (rawName != nullptr && rawName[0] != '\0') {
            char slashName[256];
            size_t i = 0;
            for (; rawName[i] != '\0' && i + 1 < sizeof(slashName); ++i) {
                slashName[i] = (rawName[i] == '.') ? '/' : rawName[i];
            }
            slashName[i] = '\0';
            env->ReleaseStringUTFChars(jTargetName, rawName);

            jclass targetCls = env->FindClass(slashName);
            if (targetCls != nullptr) {
                DEC_STR(mnV, "v", 0xD1);
                DEC_STR(msV, "(Ljava/lang/String;II)I", 0xD2);
                DEC_STR(mnP, "p", 0xD3);
                DEC_STR(msP, "(II)I", 0xD4);

                JNINativeMethod methods[2] = {
                        { mnV, msV, reinterpret_cast<void*>(native_verify) },
                        { mnP, msP, reinterpret_cast<void*>(native_ping) }
                };
                env->RegisterNatives(targetCls, methods, 2);
                if (env->ExceptionCheck()) env->ExceptionClear();
                env->DeleteLocalRef(targetCls);
            } else if (env->ExceptionCheck()) {
                env->ExceptionClear();
            }
        } else if (rawName != nullptr) {
            env->ReleaseStringUTFChars(jTargetName, rawName);
        }
        env->DeleteLocalRef(jTargetName);
    }

    return JNI_VERSION_1_6;
}
