// eggdisk.h - assembles disk images from the chunk files of EGGDATA archives (port of egg_diskv2.py).
//   EGGFDIMG<n>-INF + EGGFDIMG<n>-<track>   -> fd_EGGFDIMG<n>.d88   (floppy; chunks removed when the MD5 in the INF matches)
//   EGGHDIMG<n>-INF + EGGHDIMG<segment>     -> hd_EGGHDIMG.fdi       (hard disk; no MD5 is verified when the INF has none)
// Chunks that could not be verified are kept in "<disk id>_chunks/".
#pragma once

#include <map>

#include "common.h"

namespace eggdisk {

// Floppy disk titles from a decrypted CONFIG: upper-case disk id ("EGGFDIMG0") -> raw Shift-JIS title.
// The CONFIG lists the images (FDImage<n>ID=...) and assigns titles to them (FD<d>Assign<j>Index / Title).
using Titles = std::map<std::string, std::string>;
Titles ParseFloppyTitles(const Bytes& configText);

// Looks for chunk files in `dir`, writes the assembled images next to them and returns how many were written.
// With a title, a floppy image is named after it. The D88 header name, media type and read-only flag are not
// known: variants of them (including the title as the header name) are tried until the MD5 from the INF matches;
// if none does, the image is left exactly as assembled (blank header name).
size_t AssembleDisks(const fs::path& dir, const Titles& titles = {});

}  // namespace eggdisk
