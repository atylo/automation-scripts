
# Native (Linux/macOS, for testing the portable parts) : make
# Windows .exe via MinGW-w64                            : make win
# MSVC                                                  : cl /std:c++20 /EHsc /O2 /utf-8 *.cpp /Fe:egg_unpack.exe

SRC = main.cpp common.cpp platform.cpp pe.cpp crypto.cpp compress.cpp d88.cpp detect.cpp \
      extract_eggdata.cpp extract_type98.cpp extract_msx.cpp extract_pc98.cpp keyfinder.cpp \
      extract_datafilever.cpp extract_lzss_exe.cpp extract_x1.cpp extract_bind.cpp extract_scn.cpp extract_type60.cpp pds.cpp romdb.cpp output.cpp eggdisk.cpp extract_cnpf.cpp

# Compiler settings
CXXFLAGS = -std=c++20 -Os -Wall -Wextra \
           -ffunction-sections -fdata-sections

LDFLAGS = -Wl,--gc-sections -s

# Windows compiler
WIN_CXX ?= g++

# Separate object files for each build target
OBJECTS = $(SRC:.cpp=.o)
WIN_OBJECTS = $(SRC:.cpp=.win.o)

# Automatic header dependency generation
DEPFLAGS = -MMD -MP
DEPS = $(OBJECTS:.o=.d) $(WIN_OBJECTS:.o=.d)

# Default target
.PHONY: all win clean

all: egg_unpack

# Native build
egg_unpack: $(OBJECTS)
	$(CXX) $(OBJECTS) $(LDFLAGS) -o $@

# Windows build
win: egg_unpack.exe

egg_unpack.exe: $(WIN_OBJECTS)
	$(WIN_CXX) $(CXXFLAGS) $(WIN_OBJECTS) $(LDFLAGS) -o $@

# Compile individual source files
%.o: %.cpp
	$(CXX) $(CXXFLAGS) $(DEPFLAGS) -c $< -o $@

%.win.o: %.cpp
	$(WIN_CXX) $(CXXFLAGS) $(DEPFLAGS) -c $< -o $@

# Remove generated files
clean:
	$(RM) $(OBJECTS) $(WIN_OBJECTS) $(DEPS) egg_unpack egg_unpack.exe

# Include automatically generated header dependencies
-include $(DEPS)
