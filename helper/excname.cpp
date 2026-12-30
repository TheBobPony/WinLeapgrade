// The .def file cuts C++ names short at the "@", so this one is exported from here instead:
// ??0exception@@QAE@ABQBDH@Z, which 2000 and XP lack in msvcrt.dll. The work is done in upgshim.c.
extern "C" void * __fastcall s_exception_noalloc(void *self, int edx, const char *const *text, int zero);
class exception { public: __declspec(dllexport) exception(const char *const &text, int zero); };
exception::exception(const char *const &text, int zero) { s_exception_noalloc(this, 0, &text, zero); }
// ...and ??0bad_cast@@QAE@PBD@Z, which 2000 lacks.
extern "C" void * __fastcall s_bad_cast_text(void *self, int edx, const char *text);
class bad_cast { public: __declspec(dllexport) bad_cast(const char *text); };
bad_cast::bad_cast(const char *text) { s_bad_cast_text(this, 0, text); }
