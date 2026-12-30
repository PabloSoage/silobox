// Goes between the EGL of a program and the one of Mesa, by the door that libglvnd has for that. Without memory
// shared with the X server, that of Mesa cuts what it shows to the size that the window had when it was made,
// unless somebody asks for its size.
#include <stddef.h>
#include <glvnd/libeglabi.h>

// Without them, as where they are in a library of their own, Mesa goes on alone.
__attribute__((weak)) void *dlopen(const char *, int);
__attribute__((weak)) void *dlsym(void *, const char *);

static EGLBoolean (*swap)(EGLDisplay, EGLSurface);
static EGLBoolean (*damage)(EGLDisplay, EGLSurface, const EGLint *, EGLint);
static EGLBoolean (*ask)(EGLDisplay, EGLSurface, EGLint, EGLint *);
static void *(*find)(const char *);

static EGLBoolean swap_all(EGLDisplay display, EGLSurface surface)
{
    EGLint height;
    if (ask) ask(display, surface, EGL_HEIGHT, &height);
    return swap(display, surface);
}

static EGLBoolean swap_some(EGLDisplay display, EGLSurface surface, const EGLint *where, EGLint many)
{
    EGLint height;
    if (ask) ask(display, surface, EGL_HEIGHT, &height);
    return damage(display, surface, where, many);
}

static int is(const char *one, const char *other)
{
    while (*one && *one == *other) one++, other++;
    return *one == *other;
}

static void *look(const char *name)
{
    void *found = find(name);
    if (!found) return found;
    if (is(name, "eglSwapBuffers")) return swap = found, (void *)swap_all;
    if (is(name, "eglSwapBuffersWithDamageKHR") || is(name, "eglSwapBuffersWithDamageEXT"))
        return damage = found, (void *)swap_some;
    return found;
}

__attribute__((visibility("default")))
EGLBoolean __egl_Main(uint32_t version, const __EGLapiExports *exports, __EGLvendorInfo *vendor, __EGLapiImports *imports)
{
    void *mesa = dlopen && dlsym ? dlopen("libEGL_mesa.so.0", 1) : 0;
    __PFNEGLMAINPROC start = mesa ? (__PFNEGLMAINPROC)dlsym(mesa, __EGL_MAIN_PROTO_NAME) : 0;
    if (!start || !start(version, exports, vendor, imports)) return EGL_FALSE;
    find = imports->getProcAddress;
    ask = find("eglQuerySurface");
    imports->getProcAddress = look;
    return EGL_TRUE;
}
