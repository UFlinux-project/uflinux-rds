DOMAIN = uflinux-rds
LOCALEDIR ?= /usr/share/locale
POS := $(sort $(wildcard *.po))
.PHONY: pot update check install $(DOMAIN).pot
pot: $(DOMAIN).pot
$(DOMAIN).pot:
	xgettext --from-code=UTF-8 --package-name=$(DOMAIN) --add-comments=Translators: --no-location -L Rust -ktr -kmark -ktranslate -ktrn:1,2 -ktrc:1c,2 -o $@ $$(find ../../ctl/src -name "*.rs" | LC_ALL=C sort)
	xgettext --its=its/metadata.its --from-code=UTF-8 --no-location -j -o $@ ../../data/org.uflinux.rds.policy
	sed -i '/^"POT-Creation-Date:/d' $@
update: pot
	@set -e; for po in $(POS); do msgmerge -U --backup=none "$$po" $(DOMAIN).pot; done
check:
	@set -e; while read -r locale; do \
	  case "$$locale" in \#*|"") continue;; esac; test -f "$$locale.po"; \
	done < GNOME-LINGUAS
	@set -e; for po in $(POS); do msgfmt --check -o /dev/null "$$po"; done
	@msgcmp cs.po $(DOMAIN).pot
install: check
	@set -e; for po in $(POS); do \
	  dir="$(DESTDIR)$(LOCALEDIR)/$${po%.po}/LC_MESSAGES"; \
	  mkdir -p "$$dir"; msgfmt "$$po" -o "$$dir/$(DOMAIN).mo"; \
	done

	@set -e; temp=$$(mktemp -d); trap 'rm -rf "$$temp"' EXIT; \
	for po in $(POS); do cp "$$po" "$$temp"; echo "$${po%.po}" >> "$$temp/LINGUAS"; done; \
	sed '/^[[:space:]]*<[^>]* xml:lang=/d' ../../data/org.uflinux.rds.policy > "$$temp/org.uflinux.rds.policy"; \
	mkdir -p "$(DESTDIR)/usr/share/polkit-1/actions"; \
	GETTEXTDATADIRS="$(CURDIR)" msgfmt --xml -d "$$temp" --template="$$temp/org.uflinux.rds.policy" -o "$(DESTDIR)/usr/share/polkit-1/actions/org.uflinux.rds.policy"
