// Copyright (c) 2024, Google Inc.
//
// Permission to use, copy, modify, and/or distribute this software for any
// purpose with or without fee is hereby granted, provided that the above
// copyright notice and this permission notice appear in all copies.
//
// THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
// WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
// SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
// WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION
// OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN
// CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

// fix_fips_symbols prepares a statically linked FIPS module to avoid link-time
// relocations. It gathers undefined symbols and generates a list of symbol
// renames along with an assembly file with supporting redirector functions that
// can be linked at a fixed offset from the rest of the module.
package main

import (
	"bytes"
	"debug/elf"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"

	"boringssl.googlesource.com/boringssl.git/util/ar"
)

var (
	out        = flag.String("out", "", "File to write the generated assembly support file")
	outSymbols = flag.String("out-symbols", "", "File to write a list of symbol renames")
)

func redirectorName(symbol string) string {
	return "bcm_redirector_" + symbol
}

type SymbolSet struct {
	machine        elf.Machine
	symbolsNeeded  map[string]struct{}
	symbolsDefined map[string]struct{}
	weakSymbols    map[string]struct{}
	bssGetters     map[string]struct{}
}

func NewSymbolSet() *SymbolSet {
	return &SymbolSet{
		machine:        elf.EM_NONE,
		symbolsNeeded:  map[string]struct{}{},
		symbolsDefined: map[string]struct{}{},
		weakSymbols:    map[string]struct{}{},
		bssGetters:     map[string]struct{}{},
	}
}

func (s *SymbolSet) ProcessObject(r io.ReaderAt) error {
	elfFile, err := elf.NewFile(r)
	if err != nil {
		return err
	}

	if s.machine == elf.EM_NONE {
		s.machine = elfFile.Machine
	} else if s.machine != elfFile.Machine {
		return fmt.Errorf("machine type %s does not match previous objects, which were %s", elfFile.Machine, s.machine)
	}

	syms, err := elfFile.Symbols()
	if err != nil && err != elf.ErrNoSymbols {
		return err
	}

	for _, sym := range syms {
		bind := elf.ST_BIND(sym.Info)
		if bind == elf.STB_LOCAL {
			// Ignore local symbols.
			continue
		}
		if bind == elf.STB_WEAK {
			s.weakSymbols[sym.Name] = struct{}{}
		}
		if sym.Section != elf.SHN_UNDEF {
			// Check for global symbols to catch, e.g., colliding BSS getters.
			if _, ok := s.symbolsDefined[sym.Name]; ok {
				return fmt.Errorf("duplicate symbol %q", sym.Name)
			}
			s.symbolsDefined[sym.Name] = struct{}{}
			delete(s.symbolsNeeded, sym.Name)
		} else if strings.HasSuffix(sym.Name, "_bss_get") {
			s.bssGetters[sym.Name] = struct{}{}
		} else if _, ok := s.symbolsDefined[sym.Name]; !ok && !strings.HasPrefix(sym.Name, "BORINGSSL_bcm_text_") {
			// This process assumes that all undefined symbols are functions. If
			// any are data references, we will take the address of a redirector
			// function instead, and the redirector function will attempt to
			// jump into data. This will crash, but catch the most common
			// instances early. References should be replaced with hand-written
			// indirections like CRYPTO_get_stderr.
			if sym.Name == "stdin" || sym.Name == "stdout" || sym.Name == "stderr" {
				return fmt.Errorf("unexpected reference to symbol %q", sym.Name)
			}
			s.symbolsNeeded[sym.Name] = struct{}{}
		}
	}

	return nil
}

func (s *SymbolSet) ProcessPath(path string) error {
	if strings.HasSuffix(path, ".o") {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		if err := s.ProcessObject(f); err != nil {
			return err
		}
		return nil
	}

	if strings.HasSuffix(path, ".a") {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()

		objs, err := ar.ParseAR(f)
		if err != nil {
			return err
		}

		for filename, data := range objs {
			if err := s.ProcessObject(bytes.NewReader(data)); err != nil {
				return fmt.Errorf("error in archive member %q: %s", filename, err)
			}
		}
		return nil
	}

	return fmt.Errorf("unrecognized file extension in %q", path)
}

func main() {
	flag.Parse()
	if flag.NArg() < 1 || len(*out) == 0 || len(*outSymbols) == 0 {
		fmt.Fprintf(os.Stderr, "Usage: %s -out OUT -out-symbols SYMBOLS INPUT_FILE ...\n", os.Args[0])
		os.Exit(1)
	}

	symbolSet := NewSymbolSet()
	for _, path := range flag.Args() {
		if err := symbolSet.ProcessPath(path); err != nil {
			fmt.Fprintf(os.Stderr, "Error processing %q: %s\n", path, err)
			os.Exit(1)
		}
	}

	var supportAsm, symbolRenames bytes.Buffer
	fmt.Fprintf(&supportAsm, "#include <openssl/asm_base.h>\n")
	fmt.Fprintf(&supportAsm, "\n")
	fmt.Fprintf(&supportAsm, ".section\t.text.bcm_support, \"ax\", @progbits\n")
	fmt.Fprintf(&supportAsm, "\n")
	for _, sym := range slices.Sorted(maps.Keys(symbolSet.symbolsNeeded)) {
		// Emit a redirector for each undefined symbol.
		redirector := redirectorName(sym)
		fmt.Fprintf(&supportAsm, ".type\t%s, @function\n", redirector)
		fmt.Fprintf(&supportAsm, ".globl\t%s\n", redirector)
		fmt.Fprintf(&supportAsm, ".hidden\t%s\n", redirector)
		fmt.Fprintf(&supportAsm, "%s:\n", redirector)
		fmt.Fprintf(&supportAsm, ".cfi_startproc\n")
		switch m := symbolSet.machine; m {
		case elf.EM_AARCH64:
			fmt.Fprintf(&supportAsm, "\tAARCH64_VALID_CALL_TARGET\n")
			fmt.Fprintf(&supportAsm, "\tb\t%s\n", sym)
		case elf.EM_X86_64:
			fmt.Fprintf(&supportAsm, "\t_CET_ENDBR\n")
			fmt.Fprintf(&supportAsm, "\tjmp\t%s\n", sym)
		default:
			fmt.Fprintf(os.Stderr, "Unsupported machine type %s\n", m)
			os.Exit(1)
		}
		fmt.Fprintf(&supportAsm, ".cfi_endproc\n")
		fmt.Fprintf(&supportAsm, ".size\t%s, .-%s\n\n", redirector, redirector)

		// Rename the undefined symbol to the redirector. Note this assumes that all
		// undefined symbols are function calls and not data or function pointers.
		fmt.Fprintf(&symbolRenames, "%s %s\n", sym, redirector)
	}

	for _, sym := range slices.Sorted(maps.Keys(symbolSet.weakSymbols)) {
		// Rename weak symbols, emitted by C++ inline functions. This avoids them from
		// getting deduplicated against symbols outside the module.
		if _, defined := symbolSet.symbolsDefined[sym]; defined {
			fmt.Fprintf(&symbolRenames, "%s bcm_%s\n", sym, sym)
		}
	}

	for _, sym := range slices.Sorted(maps.Keys(symbolSet.bssGetters)) {
		// BSS getters are defined with a different symbol name than called, to work
		// around Clang's broken noinline attribute. See delocate.h.
		fmt.Fprintf(&symbolRenames, "%s_impl %s\n", sym, sym)
	}

	if err := os.WriteFile(*out, supportAsm.Bytes(), 0666); err != nil {
		fmt.Fprintf(os.Stderr, "Error writing %q: %s\n", *out, err)
		os.Exit(1)
	}
	if err := os.WriteFile(*outSymbols, symbolRenames.Bytes(), 0666); err != nil {
		fmt.Fprintf(os.Stderr, "Error writing %q: %s\n", *outSymbols, err)
		os.Exit(1)
	}
}
