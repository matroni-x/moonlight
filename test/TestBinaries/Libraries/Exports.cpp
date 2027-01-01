#include <Windows.h>

static bool initialised = false;

static const char text[] = "moonlight";

// A pointer held in writable data, so its value is an absolute address that the linker has to emit a
// relocation for. Volatile keeps /O2 from folding the load into a RIP relative lea, which would drop
// the variable and leave nothing for the mapper to relocate
static const char* volatile text_pointer = text;

bool __stdcall DllMain(void* module_handle, const unsigned long reason, void* reserved)
{
    switch (reason)
    {
        case DLL_PROCESS_ATTACH:
        {
            initialised = true;
            break;
        }
        case DLL_PROCESS_DETACH:
        {
            initialised = false;
            break;
        }
        default:
        {
            return false;
        }
    }

    return true;
}

// Reports whether DllMain ran, which is the only way initialised is ever set
extern "C" __declspec(dllexport) int IsInitialised()
{
    return initialised ? 1 : 0;
}

// An ordinary call, with arguments and a return value
extern "C" __declspec(dllexport) int Add(const int left, const int right)
{
    return left + right;
}

// Static data reached through the relocated pointer. The memory belongs to the DLL, so the caller has
// to copy it before unmapping
extern "C" __declspec(dllexport) const char* GetText()
{
    return text_pointer;
}

// Only returns a sensible value if the import address table was filled in
extern "C" __declspec(dllexport) int UsesImport()
{
    return GetTickCount64() != 0 ? 1 : 0;
}
