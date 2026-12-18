### AnyKernel3 Ramdisk Mod Script — HyperKernel Rosemary (MT6785T)
properties() { '
kernel.string=HyperKernel Rosemary (4.19.325)
do.devicecheck=1
do.modules=0
do.systemless=1
do.cleanup=1
do.cleanuponabort=0
device.name1=rosemary
device.name2=rosemary_p
device.name3=maltose
device.name4=secret
supported.versions=
supported.patchlevels=
'; }

BLOCK=boot;
IS_SLOT_DEVICE=auto;
RAMDISK_COMPRESSION=auto;
PATCH_VBMETA_FLAG=auto;

. tools/ak3-core.sh;

dump_boot;
write_boot;
