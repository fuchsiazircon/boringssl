SECTIONS
{
  .text : {
    # Place the support symbols at a fixed offset from BCM, but outside the
    # hashed region.
    *(.text.bcm_support)
    *(.rodata.bcm_support)

    BORINGSSL_bcm_text_start = .;

    # Gather everything that would end up in .text. See the default linker
    # script from `ld --verbose`. The code in these sections must have been
    # built without GOT references to avoid relocations. The compiler emits a
    # GOT reference when it takes the address of a symbol that is not known, at
    # compile time, to be in the same module. This has two consequences:
    #
    # References to symbols outside BCM must be function calls. Loading the
    # address of a function or data requires the GOT, and the distance to the
    # GOT depends on other code linked with BCM.
    #
    # Declarations for symbols in BCM must be explicitly marked as hidden.
    # Otherwise, in UNIX toolchains, the compiler is forced to pessimally assume
    # it *might* be defined in another module and go through the GOT. The linker
    # is sometimes able to optimize this via linker relaxation, but this is not
    # reliable.
    *(.text.unlikely .text.*_unlikely .text.unlikely.*)
    *(.text.exit .text.exit.*)
    *(.text.startup .text.startup.*)
    *(.text.hot .text.hot.*)
    *(SORT(.text.sorted.*))
    *(.text .stub .text.* .gnu.linkonce.t.*)

    # Move .rodata into .text, so the distance from code and data is fixed. Note
    # this is a security regression caused by FIPS's outdated requirements.
    # Attackers have more gadgets available to them.
    *(.rodata .rodata.* .gnu.linkonce.r.*)

    BORINGSSL_bcm_text_end = .;
  }

  /DISCARD/ : {
    /* These sections shouldn't exist. In order to catch any slip-ups, direct
     * the linker to discard them. */
    *(.rela.dyn)
    *(.data)
    *(.rel.ro)
    *(*.text.*)
    *(*.data.*)
  }
}
