//go:build !decaf448_static

package decaf448

/*
#cgo CFLAGS: -I${SRCDIR}/zig/include -I${SRCDIR}/include
#cgo linux LDFLAGS: -ldl

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include "decaf448.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static void *decaf448_dlopen(const char *path, const char **err_out) {
    HMODULE h = LoadLibraryA(path);
    if (!h && err_out) {
        *err_out = "LoadLibraryA failed";
    }
    return (void *)h;
}

static void *decaf448_dlsym(void *handle, const char *sym) {
    return (void *)GetProcAddress((HMODULE)handle, sym);
}
#else
#include <dlfcn.h>

static void *decaf448_dlopen(const char *path, const char **err_out) {
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!h && err_out) {
        *err_out = dlerror();
    }
    return h;
}

static void *decaf448_dlsym(void *handle, const char *sym) {
    return dlsym(handle, sym);
}
#endif

typedef struct {
    int (*scalar_validate)(const decaf448_scalar_t *);
    int (*scalar_reduce_wide)(decaf448_scalar_t *, const decaf448_wide_scalar_t *);
    int (*scalar_add)(decaf448_scalar_t *, const decaf448_scalar_t *, const decaf448_scalar_t *);
    int (*scalar_sub)(decaf448_scalar_t *, const decaf448_scalar_t *, const decaf448_scalar_t *);
    int (*scalar_mul)(decaf448_scalar_t *, const decaf448_scalar_t *, const decaf448_scalar_t *);
    int (*scalar_neg)(decaf448_scalar_t *, const decaf448_scalar_t *);

    int (*element_identity)(decaf448_element_t *);
    int (*element_generator)(decaf448_element_t *);
    int (*element_validate)(const decaf448_element_t *);
    int (*element_equal)(const decaf448_element_t *, const decaf448_element_t *);
    int (*element_add)(decaf448_element_t *, const decaf448_element_t *, const decaf448_element_t *);
    int (*element_sub)(decaf448_element_t *, const decaf448_element_t *, const decaf448_element_t *);
    int (*element_neg)(decaf448_element_t *, const decaf448_element_t *);
    int (*element_scalarmul)(decaf448_element_t *, const decaf448_element_t *, const decaf448_scalar_t *);
    int (*element_scalarmul_base)(decaf448_element_t *, const decaf448_scalar_t *);

    int (*seckey_validate)(const decaf448_seckey_t *);
    int (*pubkey_validate)(const decaf448_pubkey_t *);
    int (*pubkey_from_seckey)(decaf448_pubkey_t *, const decaf448_seckey_t *);
    int (*seckey_tweak_add)(decaf448_seckey_t *, const decaf448_seckey_t *, const decaf448_tweak_t *);
    int (*pubkey_tweak_add)(decaf448_pubkey_t *, const decaf448_pubkey_t *, const decaf448_tweak_t *);

    void (*zeroize)(void *, size_t);
} decaf448_dispatch_t;

static decaf448_dispatch_t g_decaf448_fn;

#define BIND_SYM(field, name) do { \
    void *p = decaf448_dlsym(handle, name); \
    if (!p) { \
        if (missing_out) *missing_out = name; \
        return -1; \
    } \
    g_decaf448_fn.field = p; \
} while (0)

static int decaf448_bind_all(void *handle, const char **missing_out) {
    BIND_SYM(scalar_validate, "decaf448_scalar_validate");
    BIND_SYM(scalar_reduce_wide, "decaf448_scalar_reduce_wide");
    BIND_SYM(scalar_add, "decaf448_scalar_add");
    BIND_SYM(scalar_sub, "decaf448_scalar_sub");
    BIND_SYM(scalar_mul, "decaf448_scalar_mul");
    BIND_SYM(scalar_neg, "decaf448_scalar_neg");

    BIND_SYM(element_identity, "decaf448_element_identity");
    BIND_SYM(element_generator, "decaf448_element_generator");
    BIND_SYM(element_validate, "decaf448_element_validate");
    BIND_SYM(element_equal, "decaf448_element_equal");
    BIND_SYM(element_add, "decaf448_element_add");
    BIND_SYM(element_sub, "decaf448_element_sub");
    BIND_SYM(element_neg, "decaf448_element_neg");
    BIND_SYM(element_scalarmul, "decaf448_element_scalarmul");
    BIND_SYM(element_scalarmul_base, "decaf448_element_scalarmul_base");

    BIND_SYM(seckey_validate, "decaf448_seckey_validate");
    BIND_SYM(pubkey_validate, "decaf448_pubkey_validate");
    BIND_SYM(pubkey_from_seckey, "decaf448_pubkey_from_seckey");
    BIND_SYM(seckey_tweak_add, "decaf448_seckey_tweak_add");
    BIND_SYM(pubkey_tweak_add, "decaf448_pubkey_tweak_add");

    BIND_SYM(zeroize, "decaf448_zeroize");
    return 0;
}

static int c_scalar_validate(const void *s) {
    return g_decaf448_fn.scalar_validate((const decaf448_scalar_t *)s);
}
static int c_scalar_reduce_wide(void *out, const void *wide) {
    return g_decaf448_fn.scalar_reduce_wide((decaf448_scalar_t *)out, (const decaf448_wide_scalar_t *)wide);
}
static int c_scalar_add(void *out, const void *a, const void *b) {
    return g_decaf448_fn.scalar_add((decaf448_scalar_t *)out, (const decaf448_scalar_t *)a, (const decaf448_scalar_t *)b);
}
static int c_scalar_sub(void *out, const void *a, const void *b) {
    return g_decaf448_fn.scalar_sub((decaf448_scalar_t *)out, (const decaf448_scalar_t *)a, (const decaf448_scalar_t *)b);
}
static int c_scalar_mul(void *out, const void *a, const void *b) {
    return g_decaf448_fn.scalar_mul((decaf448_scalar_t *)out, (const decaf448_scalar_t *)a, (const decaf448_scalar_t *)b);
}
static int c_scalar_neg(void *out, const void *a) {
    return g_decaf448_fn.scalar_neg((decaf448_scalar_t *)out, (const decaf448_scalar_t *)a);
}

static int c_element_identity(void *out) {
    return g_decaf448_fn.element_identity((decaf448_element_t *)out);
}
static int c_element_generator(void *out) {
    return g_decaf448_fn.element_generator((decaf448_element_t *)out);
}
static int c_element_validate(const void *elem) {
    return g_decaf448_fn.element_validate((const decaf448_element_t *)elem);
}
static int c_element_equal(const void *a, const void *b) {
    return g_decaf448_fn.element_equal((const decaf448_element_t *)a, (const decaf448_element_t *)b);
}
static int c_element_add(void *out, const void *a, const void *b) {
    return g_decaf448_fn.element_add((decaf448_element_t *)out, (const decaf448_element_t *)a, (const decaf448_element_t *)b);
}
static int c_element_sub(void *out, const void *a, const void *b) {
    return g_decaf448_fn.element_sub((decaf448_element_t *)out, (const decaf448_element_t *)a, (const decaf448_element_t *)b);
}
static int c_element_neg(void *out, const void *a) {
    return g_decaf448_fn.element_neg((decaf448_element_t *)out, (const decaf448_element_t *)a);
}
static int c_element_scalarmul(void *out, const void *point, const void *scalar) {
    return g_decaf448_fn.element_scalarmul((decaf448_element_t *)out, (const decaf448_element_t *)point, (const decaf448_scalar_t *)scalar);
}
static int c_element_scalarmul_base(void *out, const void *scalar) {
    return g_decaf448_fn.element_scalarmul_base((decaf448_element_t *)out, (const decaf448_scalar_t *)scalar);
}

static int c_seckey_validate(const void *sk) {
    return g_decaf448_fn.seckey_validate((const decaf448_seckey_t *)sk);
}
static int c_pubkey_validate(const void *pk) {
    return g_decaf448_fn.pubkey_validate((const decaf448_pubkey_t *)pk);
}
static int c_pubkey_from_seckey(void *out_pk, const void *sk) {
    return g_decaf448_fn.pubkey_from_seckey((decaf448_pubkey_t *)out_pk, (const decaf448_seckey_t *)sk);
}
static int c_seckey_tweak_add(void *out_sk, const void *sk, const void *tweak) {
    return g_decaf448_fn.seckey_tweak_add((decaf448_seckey_t *)out_sk, (const decaf448_seckey_t *)sk, (const decaf448_tweak_t *)tweak);
}
static int c_pubkey_tweak_add(void *out_pk, const void *pk, const void *tweak) {
    return g_decaf448_fn.pubkey_tweak_add((decaf448_pubkey_t *)out_pk, (const decaf448_pubkey_t *)pk, (const decaf448_tweak_t *)tweak);
}
static void c_zeroize(void *ptr, size_t len) {
    g_decaf448_fn.zeroize(ptr, len);
}

#define DECAF_ALIGNOF(T) offsetof(struct { char c; T x; }, x)

static size_t c_sizeof_scalar(void)      { return sizeof(decaf448_scalar_t); }
static size_t c_alignof_scalar(void)     { return DECAF_ALIGNOF(decaf448_scalar_t); }
static size_t c_sizeof_wide_scalar(void) { return sizeof(decaf448_wide_scalar_t); }
static size_t c_alignof_wide_scalar(void){ return DECAF_ALIGNOF(decaf448_wide_scalar_t); }
static size_t c_sizeof_element(void)     { return sizeof(decaf448_element_t); }
static size_t c_alignof_element(void)    { return DECAF_ALIGNOF(decaf448_element_t); }
static size_t c_sizeof_seckey(void)      { return sizeof(decaf448_seckey_t); }
static size_t c_alignof_seckey(void)     { return DECAF_ALIGNOF(decaf448_seckey_t); }
static size_t c_sizeof_pubkey(void)      { return sizeof(decaf448_pubkey_t); }
static size_t c_alignof_pubkey(void)     { return DECAF_ALIGNOF(decaf448_pubkey_t); }
static size_t c_sizeof_tweak(void)       { return sizeof(decaf448_tweak_t); }
static size_t c_alignof_tweak(void)      { return DECAF_ALIGNOF(decaf448_tweak_t); }
*/
import "C"

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"unsafe"
)

// OpenSharedLibrary loads a native shared library at path and returns its opaque handle.
func OpenSharedLibrary(path string) (uintptr, error) {
	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))

	var cErr *C.char
	handle := C.decaf448_dlopen(cPath, &cErr)
	if handle == nil {
		msg := "unknown dlopen error"
		if cErr != nil {
			msg = C.GoString(cErr)
		}
		return 0, fmt.Errorf("decaf448: failed to load native library %q: %s", path, msg)
	}
	return uintptr(handle), nil
}

// LookupSymbol resolves an exported C symbol inside a loaded shared library handle.
func LookupSymbol(handle uintptr, symbol string) (unsafe.Pointer, error) {
	if handle == 0 {
		return nil, fmt.Errorf("decaf448: nil library handle when resolving %q", symbol)
	}
	cSym := C.CString(symbol)
	defer C.free(unsafe.Pointer(cSym))

	//nolint:govet // handle comes directly from dlopen/LoadLibraryA in the current process.
	ptr := C.decaf448_dlsym(*(*unsafe.Pointer)(unsafe.Pointer(&handle)), cSym)
	if ptr == nil {
		return nil, fmt.Errorf("decaf448: missing exported symbol %q", symbol)
	}
	return ptr, nil
}

// LoadNativeLibrary resolves and opens a shared library for baseName using:
//  1. explicitPathEnv (e.g. DECAF448_LIB_PATH)
//  2. explicitDirEnv (e.g. DECAF448_LIB_DIR/<sharedLibName>)
//  3. prebuilt/<goos>_<goarch>/<sharedLibName> inside searchDirs
//  4. Cached on-demand `zig build-lib -dynamic` compilation from fallbackSourcePaths
func LoadNativeLibrary(
	baseName string,
	explicitPathEnv string,
	explicitDirEnv string,
	optimizeEnv string,
	searchDirs []string,
	fallbackSourcePaths []string,
) (uintptr, error) {
	plat, err := DetectPlatform()
	if err != nil {
		return 0, err
	}
	libFilename := plat.SharedLibName(baseName)

	if rawPath := strings.TrimSpace(os.Getenv(explicitPathEnv)); rawPath != "" {
		if info, statErr := os.Stat(rawPath); statErr == nil && !info.IsDir() {
			abs, err := filepath.Abs(rawPath)
			if err != nil {
				return 0, err
			}
			return OpenSharedLibrary(abs)
		}
	}

	if rawDir := strings.TrimSpace(os.Getenv(explicitDirEnv)); rawDir != "" {
		cand := filepath.Join(rawDir, libFilename)
		if info, statErr := os.Stat(cand); statErr == nil && !info.IsDir() {
			abs, err := filepath.Abs(cand)
			if err != nil {
				return 0, err
			}
			return OpenSharedLibrary(abs)
		}
	}

	for _, dir := range searchDirs {
		if dir == "" {
			continue
		}
		cand := filepath.Join(dir, "prebuilt", plat.TargetID, libFilename)
		if info, statErr := os.Stat(cand); statErr == nil && !info.IsDir() {
			abs, err := filepath.Abs(cand)
			if err != nil {
				return 0, err
			}
			return OpenSharedLibrary(abs)
		}
	}

	var resolvedCApi string
	for _, src := range fallbackSourcePaths {
		if src == "" {
			continue
		}
		if realPath, evalErr := filepath.EvalSymlinks(src); evalErr == nil {
			if info, statErr := os.Stat(realPath); statErr == nil && !info.IsDir() {
				abs, err := filepath.Abs(realPath)
				if err == nil {
					resolvedCApi = abs
					break
				}
			}
		}
	}
	if resolvedCApi == "" {
		return 0, fmt.Errorf(
			"decaf448: could not locate prebuilt %s or Zig source among %v (set %s or run ./go/scripts/package.sh)",
			libFilename, fallbackSourcePaths, explicitDirEnv,
		)
	}

	zigBin, err := findZigExecutable()
	if err != nil {
		return 0, err
	}
	optimize := strings.TrimSpace(os.Getenv(optimizeEnv))
	if optimize == "" {
		optimize = "ReleaseFast"
	}

	fingerprint := sourceFingerprint(filepath.Dir(resolvedCApi))
	hash := fnv1a64Hex(fmt.Sprintf("%s-go-0.2.0|%s|%s|%s", baseName, plat.ZigTriple, optimize, fingerprint))
	cacheDir := filepath.Join(os.TempDir(), fmt.Sprintf("%s-go-%s", baseName, hash))
	outLib := filepath.Join(cacheDir, libFilename)

	if info, statErr := os.Stat(outLib); statErr != nil || info.IsDir() {
		if err := os.MkdirAll(cacheDir, 0o755); err != nil {
			return 0, err
		}
		localCache := filepath.Join(cacheDir, "zig-local-cache")
		globalCache := filepath.Join(cacheDir, "zig-global-cache")
		_ = os.MkdirAll(localCache, 0o755)
		_ = os.MkdirAll(globalCache, 0o755)

		tmpLib := filepath.Join(cacheDir, fmt.Sprintf("%s.%d.tmp", libFilename, os.Getpid()))
		args := []string{
			"build-lib",
			"-dynamic",
			"-O" + optimize,
		}
		if plat.UsePIC {
			args = append(args, "-fPIC")
		}
		args = append(
			args,
			"-target", plat.ZigTriple,
			"-femit-bin="+tmpLib,
			"-Mroot="+resolvedCApi,
		)

		cmd := exec.Command(zigBin, args...)
		cmd.Env = append(
			os.Environ(),
			"ZIG_LOCAL_CACHE_DIR="+localCache,
			"ZIG_GLOBAL_CACHE_DIR="+globalCache,
		)
		out, runErr := cmd.CombinedOutput()
		if runErr != nil {
			_ = os.Remove(tmpLib)
			return 0, fmt.Errorf("decaf448: zig build-lib failed for %s (%s): %v\n%s", baseName, plat.ZigTriple, runErr, string(out))
		}
		if err := os.Rename(tmpLib, outLib); err != nil {
			_ = os.Remove(tmpLib)
			return 0, err
		}
	}

	return OpenSharedLibrary(outLib)
}

func findZigExecutable() (string, error) {
	if envZig := strings.TrimSpace(os.Getenv("ZIG")); envZig != "" {
		if info, err := os.Stat(envZig); err == nil && !info.IsDir() {
			return envZig, nil
		}
	}
	if p, err := exec.LookPath("zig"); err == nil {
		return p, nil
	}
	exe := "zig"
	if runtime.GOOS == "windows" {
		exe = "zig.exe"
	}
	for _, dir := range []string{"/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"} {
		cand := filepath.Join(dir, exe)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand, nil
		}
	}
	return "", fmt.Errorf("decaf448: failed to locate `zig` compiler (install Zig 0.17.1+ or set ZIG=/path/to/zig)")
}

func sourceFingerprint(srcDir string) string {
	var parts []string
	dirs := []string{srcDir, filepath.Join(filepath.Dir(srcDir), "include")}
	for _, d := range dirs {
		realDir, err := filepath.EvalSymlinks(d)
		if err != nil {
			continue
		}
		entries, err := os.ReadDir(realDir)
		if err != nil {
			continue
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if !e.IsDir() && (strings.HasSuffix(e.Name(), ".zig") || strings.HasSuffix(e.Name(), ".h")) {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, name := range names {
			info, err := os.Stat(filepath.Join(realDir, name))
			if err == nil {
				parts = append(parts, fmt.Sprintf("%s:%d:%d", name, info.Size(), info.ModTime().UnixNano()))
			}
		}
	}
	return strings.Join(parts, "|")
}

func fnv1a64Hex(s string) string {
	var hash uint64 = 0xcbf29ce484222325
	const prime uint64 = 0x100000001b3
	for i := 0; i < len(s); i++ {
		hash ^= uint64(s[i])
		hash *= prime
	}
	return fmt.Sprintf("%016x", hash)
}

var (
	initOnce   sync.Once
	initHandle uintptr
	initErr    error
)

func ensureNativeLoaded() {
	initOnce.Do(func() {
		var pkgDir string
		if _, file, _, ok := runtime.Caller(0); ok {
			pkgDir = filepath.Dir(file)
		}
		cwd, _ := os.Getwd()

		searchDirs := []string{pkgDir, cwd}
		var fallbackSources []string
		if pkgDir != "" {
			fallbackSources = append(
				fallbackSources,
				filepath.Join(pkgDir, "zig", "src", "c_api.zig"),
				filepath.Join(pkgDir, "..", "src", "c_api.zig"),
			)
		}
		fallbackSources = append(
			fallbackSources,
			filepath.Join("zig", "src", "c_api.zig"),
			filepath.Join("go", "zig", "src", "c_api.zig"),
			filepath.Join("src", "c_api.zig"),
			filepath.Join("..", "src", "c_api.zig"),
		)

		h, err := LoadNativeLibrary(
			"decaf448",
			"DECAF448_LIB_PATH",
			"DECAF448_LIB_DIR",
			"DECAF448_ZIG_OPTIMIZE",
			searchDirs,
			fallbackSources,
		)
		if err != nil {
			initErr = err
			return
		}

		var missing *C.char
		//nolint:govet // h is an opaque native library handle returned by dlopen/LoadLibraryA.
		rc := C.decaf448_bind_all(*(*unsafe.Pointer)(unsafe.Pointer(&h)), &missing)
		if rc != 0 {
			sym := "<unknown>"
			if missing != nil {
				sym = C.GoString(missing)
			}
			initErr = fmt.Errorf("decaf448: native library missing required C ABI symbol %q", sym)
			return
		}
		initHandle = h
	})
	if initErr != nil {
		panic(initErr)
	}
}

// NativeHandle returns the loaded libdecaf448 shared library handle (or 0 in static builds).
func NativeHandle() uintptr {
	ensureNativeLoaded()
	return initHandle
}

func cCalloc(size uintptr) unsafe.Pointer {
	if size == 0 {
		size = 1
	}
	ptr := C.calloc(1, C.size_t(size))
	if ptr == nil {
		panic("decaf448: out of native memory in calloc")
	}
	return ptr
}

func cFree(ptr unsafe.Pointer) {
	if ptr != nil {
		C.free(ptr)
	}
}

func rawStructLayouts() [6]struct{ size, align int } {
	return [6]struct{ size, align int }{
		{int(C.c_sizeof_scalar()), int(C.c_alignof_scalar())},
		{int(C.c_sizeof_wide_scalar()), int(C.c_alignof_wide_scalar())},
		{int(C.c_sizeof_element()), int(C.c_alignof_element())},
		{int(C.c_sizeof_seckey()), int(C.c_alignof_seckey())},
		{int(C.c_sizeof_pubkey()), int(C.c_alignof_pubkey())},
		{int(C.c_sizeof_tweak()), int(C.c_alignof_tweak())},
	}
}

func rawScalarValidate(s unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_scalar_validate(s))
}

func rawScalarReduceWide(out, wide unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_scalar_reduce_wide(out, wide))
}

func rawScalarAdd(out, a, b unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_scalar_add(out, a, b))
}

func rawScalarSub(out, a, b unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_scalar_sub(out, a, b))
}

func rawScalarMul(out, a, b unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_scalar_mul(out, a, b))
}

func rawScalarNeg(out, a unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_scalar_neg(out, a))
}

func rawElementIdentity(out unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_element_identity(out))
}

func rawElementGenerator(out unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_element_generator(out))
}

func rawElementValidate(elem unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_element_validate(elem))
}

func rawElementEqual(a, b unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_element_equal(a, b))
}

func rawElementAdd(out, a, b unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_element_add(out, a, b))
}

func rawElementSub(out, a, b unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_element_sub(out, a, b))
}

func rawElementNeg(out, a unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_element_neg(out, a))
}

func rawElementScalarmul(out, point, scalar unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_element_scalarmul(out, point, scalar))
}

func rawElementScalarmulBase(out, scalar unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_element_scalarmul_base(out, scalar))
}

func rawSeckeyValidate(sk unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_seckey_validate(sk))
}

func rawPubkeyValidate(pk unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_pubkey_validate(pk))
}

func rawPubkeyFromSeckey(outPk, sk unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_pubkey_from_seckey(outPk, sk))
}

func rawSeckeyTweakAdd(outSk, sk, tweak unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_seckey_tweak_add(outSk, sk, tweak))
}

func rawPubkeyTweakAdd(outPk, pk, tweak unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_pubkey_tweak_add(outPk, pk, tweak))
}

func rawZeroize(ptr unsafe.Pointer, n uintptr) {
	ensureNativeLoaded()
	C.c_zeroize(ptr, C.size_t(n))
}
