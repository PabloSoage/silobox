// Goes before the library with its name. Without memory shared with the X server, that of Mesa cuts what it shows
// to the size that the window had when it was made, unless somebody asks for its size.

unsigned eglQuerySurface(void *display, void *surface, int what, int *value);
void *dlsym(void *, const char *);

unsigned eglSwapBuffers(void *display, void *surface)
{
    static unsigned (*swap)(void *, void *);
    int height;
    if (!swap) swap = dlsym((void *)-1L /* RTLD_NEXT */, "eglSwapBuffers");
    eglQuerySurface(display, surface, 0x3056, &height);
    return swap(display, surface);
}
