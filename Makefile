# The program itself is built with cargo; see README.md.
FIGURES := $(patsubst %.d2,%.svg,$(wildcard doc/*.d2))

.PHONY: figures
figures: $(FIGURES)

doc/%.svg: doc/%.d2
	d2 --pad 4 $< $@
