.PHONY: pot update check install
pot update check install:
	@set -e; for d in ctl web; do $(MAKE) -C "$$d" $@; done
