.PHONY: all clean build_clean

all: Dopamine.ipa

Dopamine.ipa: build/Build/Products/Debug-iphoneos/Dopamine.app
	@echo Ad-Hoc signing Dopamine
	@mkdir -p build/Build/Products/Debug-iphoneos/Dopamine.app/Frameworks
	cp -R Terminus.framework build/Build/Products/Debug-iphoneos/Dopamine.app/Frameworks/
	@for f in kernelcache sptm.img4 txm.img4; do if [ -f "$$f" ]; then cp "$$f" build/Build/Products/Debug-iphoneos/Dopamine.app/; fi; done
ifneq ($(SKIP_PACK),1)
	@# AMFI developer-branch probe: a helper inside the bundle so ESign re-signs it with the user's certificate.
	@mkdir -p build/Build/Products/Debug-iphoneos/Dopamine.app/Frameworks/JBTool.framework
	@xcrun --sdk iphoneos clang -arch arm64 -miphoneos-version-min=15.0 -O2 -o build/Build/Products/Debug-iphoneos/Dopamine.app/Frameworks/JBTool.framework/JBTool ../Terminus/helpers/jbtool.c
	@cp ../Terminus/helpers/JBTool-Info.plist build/Build/Products/Debug-iphoneos/Dopamine.app/Frameworks/JBTool.framework/Info.plist
	@cp build/Build/Products/Debug-iphoneos/Dopamine.app/Frameworks/JBTool.framework/JBTool build/Build/Products/Debug-iphoneos/Dopamine.app/Frameworks/jbtool
	@# Wrap every bootstrap/basebin Mach-O in a framework so ESign signs it with the developer certificate.
	@PY=$$( [ -x ../.images-venv/bin/python ] && echo ../.images-venv/bin/python || echo python3 ); $$PY ../Terminus/helpers/pack_bootstrap.py build/Build/Products/Debug-iphoneos/Dopamine.app .. || echo "pack_bootstrap failed (non-fatal)"
endif
	xattr -rc build/Build/Products/Debug-iphoneos/Dopamine.app
	ldid -SDopamine/Dopamine.entitlements build/Build/Products/Debug-iphoneos/Dopamine.app/Dopamine
	ldid -s build/Build/Products/Debug-iphoneos/Dopamine.app
	rm -rf Payload Dopamine.ipa
	mkdir Payload
	cp -r build/Build/Products/Debug-iphoneos/Dopamine.app Payload/Dopamine.app
	zip -Ar Dopamine.ipa Payload
	rm -rf Payload
	rm -rf Dopamine.tipa
	cp Dopamine.ipa Dopamine.tipa

ifeq ($(NIGHTLY), 1)
build/Build/Products/Debug-iphoneos/Dopamine.app: FORCE
	xcodebuild -scheme Dopamine -derivedDataPath build -destination 'generic/platform=iOS' CODE_SIGN_IDENTITY="" CODE_SIGNING_REQUIRED=NO GCC_PREPROCESSOR_DEFINITIONS='NIGHTLY=1 COMMIT_HASH=\"$(COMMIT_HASH)\"'
else
build/Build/Products/Debug-iphoneos/Dopamine.app: FORCE
	xcodebuild -scheme Dopamine -derivedDataPath build -destination 'generic/platform=iOS' CODE_SIGN_IDENTITY="" CODE_SIGNING_REQUIRED=NO
endif

clean:
	rm -rf build Payload Dopamine.ipa Dopamine.tipa

build_clean:
	rm -rf Payload build

FORCE: ;