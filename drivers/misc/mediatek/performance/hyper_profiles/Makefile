# SPDX-License-Identifier: GPL-2.0

ccflags-y += -I$(srctree)/drivers/misc/mediatek/base/power/include/ \
	     -I$(srctree)/drivers/misc/mediatek/include/mt-plat/ \
	     -I$(srctree)/drivers/devfreq/ \
	     -I$(srctree)/drivers/gpu/mediatek/gpufreq/include/ \
	     -I$(srctree)/drivers/gpu/mediatek/ged/include/

obj-$(CONFIG_HYPER_PROFILES) += hyper_profiles_core.o hyper_profiles_table.o
