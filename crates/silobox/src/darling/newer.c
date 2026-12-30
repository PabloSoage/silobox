// The same as what is before, for the versions of Darling that have all the rest.

// The method of CAOpenGLLayer that others call when they have drawn sends it all, and in Darling it does nothing.
// Java leaves its context after calling it, so what Darling does then is for nobody, and what was drawn is not seen
// until the next time.
void *objc_getClass(const char *);
void *sel_registerName(const char *);
void *class_replaceMethod(void *, void *, const void *, const char *);
void *dlsym(void *, const char *);
void _dyld_register_func_for_add_image(void (*)(const void *, long));
static void (*finish)(void);

static void drawn(void *self, void *name, void *context, void *format, double time, void *shown) { finish(); }

// Who asks another thread for something waits until it is done, and what it gave can be a block in its own stack.
// Darling let it go after waking the one that waited, until 23/12/2026: its stack had something else by then, and
// Java ended now and then as it started. With a copy it does not matter which is first.
void *object_getClass(void *);
void *class_getInstanceMethod(void *, void *);
void *_Block_copy(const void *);
void _Block_release(const void *);
extern void *_NSConcreteStackBlock[];
typedef void (*Perform)(void *, void *, void *, void *, void *, signed char, void *);
static Perform perform[2];

static void ask(Perform how, void *self, void *name, void *what, void *thread, void *with, signed char wait, void *modes)
{
    void *own = with && *(void **)with == (void *)_NSConcreteStackBlock ? _Block_copy(with) : 0;
    how(self, name, what, thread, own ? own : with, wait, modes);
    if (own) _Block_release(own);
}

static void of_object(void *self, void *name, void *what, void *thread, void *with, signed char wait, void *modes)
{
    ask(perform[0], self, name, what, thread, with, wait, modes);
}

static void of_class(void *self, void *name, void *what, void *thread, void *with, signed char wait, void *modes)
{
    ask(perform[1], self, name, what, thread, with, wait, modes);
}

static void look_for_threads(void)
{
    void *object = objc_getClass("NSObject"), *kind = object ? object_getClass(object) : 0;
    void *name = sel_registerName("performSelector:onThread:withObject:waitUntilDone:modes:");
    if (perform[1] || !kind || !class_getInstanceMethod(object, name) || !class_getInstanceMethod(kind, name)) return;
    perform[0] = (Perform)class_replaceMethod(object, name, of_object, "v@::@@c@");
    perform[1] = (Perform)class_replaceMethod(kind, name, of_class, "v@::@@c@");
}

static void look(const void *image, long moved)
{
    look_for_threads();
    // Those of others come after the one that has it.
    void *layer = finish ? 0 : objc_getClass("CAOpenGLLayer");
    if (!layer || !(finish = dlsym((void *)-2, "glFinish"))) return;
    class_replaceMethod(layer, sel_registerName("drawInCGLContext:pixelFormat:forLayerTime:displayTime:"), drawn,
        "v@:^v^vd^v");
}

__attribute__((constructor)) static void watch(void) { _dyld_register_func_for_add_image(look); }

__attribute__((used, section("__DATA,__interpose"))) static const void *const instead[][2] = {
    {whole, pthread_get_stackaddr_np},
};
