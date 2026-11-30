unexport GOBIN

GO           ?= go
pkgs          = ./...
test-flags   := -race

all:: test

.PHONY: test
test: collector/fixtures/sys/.unpacked collector/fixtures/udev/.unpacked
	@echo ">> running tests"
	$(GO) test -short $(test-flags) $(pkgs)

%/.unpacked: %.ttar
	@echo ">> extracting fixtures"
	if [ -d $(dir $@) ] ; then rm -rf $(dir $@) ; fi
	./ttar -C $(dir $*) -x -f $*.ttar
	touch $@

update_fixtures:
	rm -vf collector/fixtures/sys/.unpacked
	./ttar -C collector/fixtures -c -f collector/fixtures/sys.ttar sys
	rm -vf collector/fixtures/udev/.unpacked
	./ttar -C collector/fixtures -c -f collector/fixtures/udev.ttar udev
