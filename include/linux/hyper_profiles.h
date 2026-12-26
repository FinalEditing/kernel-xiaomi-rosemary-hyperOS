/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Hyper Kernel Performance & Power Profiles for Xiaomi Rosemary (MT6785T)
 */

#ifndef _LINUX_HYPER_PROFILES_H
#define _LINUX_HYPER_PROFILES_H

#include <linux/bitops.h>
#include <linux/errno.h>
#include <linux/types.h>

enum hyper_profile_id {
	HYPER_PROFILE_BALANCED = 0,
	HYPER_PROFILE_POWERSAVE,
	HYPER_PROFILE_ULTRA_BATTERY,
	HYPER_PROFILE_PERFORMANCE,
	HYPER_PROFILE_GAMING,
	HYPER_PROFILE_GAMING_MAX,
	HYPER_PROFILE_COOL_MULTITASK,
	HYPER_PROFILE_SCREEN_OFF,
	HYPER_PROFILE_STRICT_PERF,
	HYPER_PROFILE_STATIC_MAX,
	HYPER_PROFILE_MAX
};

enum hyper_thermal_tier {
	HYPER_THERMAL_STOCK = 0,
	HYPER_THERMAL_PERFORMANCE = 1,
	HYPER_THERMAL_STRICT = 2,
	HYPER_THERMAL_EXTREME = 3,
};

enum hyper_lock_bits {
	HYPER_LOCK_PPM		= BIT(0),
	HYPER_LOCK_CPUSET	= BIT(1),
	HYPER_LOCK_UCLAMP	= BIT(2),
	HYPER_LOCK_GED		= BIT(3),
	HYPER_LOCK_ALL		= 0x0f,
};

struct hyper_cpu_cfg {
	int c0_min_khz;
	int c0_max_khz;
	int c1_min_khz;
	int c1_max_khz;
	int hard_max_c0_khz;	/* -1 = unlimited */
	int hard_max_c1_khz;	/* -1 = unlimited */
	int sysboost_min_c0_khz; /* -1 = cleared */
	int sysboost_min_c1_khz; /* -1 = cleared */
};

struct hyper_sugov_cfg {
	unsigned int up_rate_limit_us;
	unsigned int down_rate_limit_us;
	unsigned int hispeed_load;
	unsigned int hispeed_freq;
	bool iowait_boost_enable;
	unsigned int iowait_boost_max;
};

struct hyper_cons_cfg {
	unsigned int sampling_rate;
	unsigned int up_threshold;
	unsigned int down_threshold;
	unsigned int freq_step;
	unsigned int sampling_down_factor;
	unsigned int ignore_nice_load;
};

struct hyper_ondemand_cfg {
	unsigned int sampling_rate;
	unsigned int up_threshold;
	unsigned int io_is_busy;
	unsigned int sampling_down_factor;
	unsigned int powersave_bias;
	unsigned int ignore_nice_load;
};

struct hyper_gov_cfg {
	const char *c0_gov;
	const char *c1_gov;
	struct hyper_sugov_cfg sugov_c0;
	struct hyper_sugov_cfg sugov_c1;
	struct hyper_cons_cfg cons;
	struct hyper_ondemand_cfg ondemand;
};

struct hyper_cpuset_cfg {
	const char *top_app;
	const char *foreground;
	const char *background;
	const char *system_background;
	const char *restricted;
	const char *camera_daemon;
	const char *dex2oat;
};

struct hyper_uclamp_group_cfg {
	unsigned int min_pct;
	unsigned int max_pct;
	int latency_sensitive;	/* 0, 1, or -1 (leave untouched) */
};

struct hyper_stune_group_cfg {
	int boost;
	int prefer_idle;
};

struct hyper_uclamp_cfg {
	struct hyper_uclamp_group_cfg top_app;
	struct hyper_uclamp_group_cfg foreground;
	struct hyper_uclamp_group_cfg background;
	struct hyper_uclamp_group_cfg system_background;
	struct hyper_uclamp_group_cfg camera_daemon;
	struct hyper_uclamp_group_cfg rt;
	unsigned int global_util_min;
	unsigned int global_util_max;
	unsigned int global_util_min_rt;
	struct hyper_stune_group_cfg stune_top_app;
	struct hyper_stune_group_cfg stune_foreground;
	struct hyper_stune_group_cfg stune_background;
};

struct hyper_ged_cfg {
	unsigned int min_opp_idx;	/* 0=900MHz .. 42=270MHz */
	unsigned int max_opp_idx;	/* 0=900MHz .. 42=270MHz */
	int tuning_mode;		/* 0=DEFAULT,1=LP,2=JUST_MAKE,3=PERF */
	int dvfs_margin_value;		/* GED FB DVFS margin encoding */
	int timer_base_dvfs_margin;	/* GED TB DVFS margin encoding */
	int loading_base_dvfs_step;	/* GED loading step encoding, -1=def */
	int gx_game_mode;
	int gx_boost_on;
	int gx_force_cpu_boost;
	int ged_smart_boost;
	int ged_boost_enable;
	int ged_monitor_3d_fence_disable;
};

struct hyper_mem_cfg {
	int ddr_opp;		/* DDR_OPP_0..5 or -1 (UNREQ) */
	int cm_mgr_enable;
	int cm_mgr_disable_fb;
};

struct hyper_sched_cfg {
	int sched_boost_type;
	int big_task_rotation;
	unsigned int migration_cost_ns;
	unsigned int latency_ns;
	unsigned int min_granularity_ns;
	unsigned int wakeup_granularity_ns;
	int touch_boost_enable;
	int touch_boost_freq_khz;
	int gbe_boost;
};

struct hyper_vm_cfg {
	int swappiness;
	int vfs_cache_pressure;
	int dirty_ratio;
	int dirty_background_ratio;
	int watermark_scale_factor;
};

struct hyper_profile_desc {
	enum hyper_profile_id id;
	const char *name;
	const char *description;
	struct hyper_cpu_cfg cpu;
	struct hyper_gov_cfg gov;
	struct hyper_cpuset_cfg cpuset;
	struct hyper_uclamp_cfg uclamp;
	struct hyper_ged_cfg ged;
	struct hyper_mem_cfg mem;
	struct hyper_sched_cfg sched;
	struct hyper_vm_cfg vm;
	bool disable_imax;
	unsigned int cci_mode;
	unsigned int power_mode;
	unsigned int auto_lock_mode;
	unsigned int lock_poll_ms;
	enum hyper_thermal_tier thermal_tier;
};

int hyper_profiles_thermal_tier(void);

/* Cross-subsystem helper APIs */
#ifdef CONFIG_CPUSETS
int hyper_cpuset_set_cpus(const char *relpath, const char *cpulist);
#else
static inline int hyper_cpuset_set_cpus(const char *relpath, const char *cpulist)
{
	return 0;
}
#endif

#if defined(CONFIG_UCLAMP_TASK_GROUP) && !defined(CONFIG_SCHED_TUNE)
int hyper_uclamp_set_group(const char *relpath, unsigned int min_pct,
			   unsigned int max_pct, int latency_sensitive);
int hyper_uclamp_set_global(unsigned int util_min, unsigned int util_max,
			    unsigned int util_min_rt);
#else
static inline int hyper_uclamp_set_group(const char *relpath,
					 unsigned int min_pct,
					 unsigned int max_pct,
					 int latency_sensitive)
{
	return 0;
}

static inline int hyper_uclamp_set_global(unsigned int util_min,
					  unsigned int util_max,
					  unsigned int util_min_rt)
{
	return 0;
}
#endif

#ifdef CONFIG_SCHED_TUNE
int hyper_stune_set_group(const char *relpath, int boost, int prefer_idle);
#else
static inline int hyper_stune_set_group(const char *relpath, int boost,
					int prefer_idle)
{
	return 0;
}
#endif

#ifdef CONFIG_CPU_FREQ_GOV_SCHEDUTIL
int schedutil_set_tunables_ext(int cpu, unsigned int up_us,
			       unsigned int down_us,
			       unsigned int hispeed_load,
			       unsigned int hispeed_freq,
			       bool iowait_boost_enable,
			       unsigned int iowait_boost_max);
int schedutil_get_tunables_ext(int cpu, unsigned int *up_us,
			       unsigned int *down_us,
			       unsigned int *hispeed_load,
			       unsigned int *hispeed_freq,
			       bool *iowait_boost_enable,
			       unsigned int *iowait_boost_max);
#else
static inline int schedutil_set_tunables_ext(int cpu, unsigned int up_us,
					     unsigned int down_us,
					     unsigned int hispeed_load,
					     unsigned int hispeed_freq,
					     bool iowait_boost_enable,
					     unsigned int iowait_boost_max)
{
	return -ENODEV;
}

static inline int schedutil_get_tunables_ext(int cpu, unsigned int *up_us,
					     unsigned int *down_us,
					     unsigned int *hispeed_load,
					     unsigned int *hispeed_freq,
					     bool *iowait_boost_enable,
					     unsigned int *iowait_boost_max)
{
	return -ENODEV;
}
#endif

/* CPUFreq & governor helpers */
int hyper_cpufreq_set_governor(int cpu, const char *gov_name);
#ifdef CONFIG_HYPER_PROFILES
void hyper_profiles_on_gov_selected(int cpu, const char *gov_name);
ssize_t hyper_profiles_append_avail_govs(char *buf, ssize_t cur_len,
					 ssize_t max_len);
ssize_t hyper_profiles_get_cpufreq_gov(char *buf, ssize_t max_len);
bool hyper_profiles_try_apply_by_name(const char *name);
#else
static inline void hyper_profiles_on_gov_selected(int cpu,
						  const char *gov_name) {}
static inline ssize_t hyper_profiles_append_avail_govs(char *buf,
						       ssize_t cur_len,
						       ssize_t max_len)
{
	return cur_len;
}
static inline ssize_t hyper_profiles_get_cpufreq_gov(char *buf, ssize_t max_len)
{
	return 0;
}
static inline bool hyper_profiles_try_apply_by_name(const char *name)
{
	return false;
}
#endif
#ifdef CONFIG_CPU_FREQ_GOV_CONSERVATIVE
int hyper_conservative_apply_cfg(int cpu, const struct hyper_cons_cfg *cfg);
int hyper_conservative_get_cfg(int cpu, struct hyper_cons_cfg *cfg);
#else
static inline int hyper_conservative_apply_cfg(int cpu,
					       const struct hyper_cons_cfg *cfg)
{
	return -ENODEV;
}
static inline int hyper_conservative_get_cfg(int cpu,
					     struct hyper_cons_cfg *cfg)
{
	return -ENODEV;
}
#endif
#ifdef CONFIG_CPU_FREQ_GOV_ONDEMAND
int hyper_ondemand_apply_cfg(int cpu, const struct hyper_ondemand_cfg *cfg);
int hyper_ondemand_get_cfg(int cpu, struct hyper_ondemand_cfg *cfg);
#else
static inline int hyper_ondemand_apply_cfg(int cpu,
					   const struct hyper_ondemand_cfg *cfg)
{
	return -ENODEV;
}
static inline int hyper_ondemand_get_cfg(int cpu,
					 struct hyper_ondemand_cfg *cfg)
{
	return -ENODEV;
}
#endif

/* MediaTek subsystem wrappers */
#ifdef CONFIG_MTK_GPU_SUPPORT
void hyper_ged_apply_profile(const struct hyper_ged_cfg *cfg);
void hyper_ged_kpi_set_profile(int game_mode, int boost_on, int force_cpu_boost);
void hyper_ged_bridge_set_boost(int enable);
void hyper_ged_fence_set_profile(int smart_boost, int disable_monitor);
#else
static inline void hyper_ged_apply_profile(const struct hyper_ged_cfg *cfg) {}
static inline void hyper_ged_kpi_set_profile(int game_mode, int boost_on,
					     int force_cpu_boost) {}
static inline void hyper_ged_bridge_set_boost(int enable) {}
static inline void hyper_ged_fence_set_profile(int smart_boost,
					       int disable_monitor) {}
#endif

void hyper_cm_mgr_set_profile(int enable, int disable_fb);

#ifdef CONFIG_MTK_PERFMGR_TOUCH_BOOST
void hyper_ktch_set_profile(int enable, int target_freq_khz);
#else
static inline void hyper_ktch_set_profile(int enable, int target_freq_khz) {}
#endif

#ifdef CONFIG_MTK_GBE
void hyper_gbe_set_boost(int enable);
#else
static inline void hyper_gbe_set_boost(int enable) {}
#endif

#endif /* _LINUX_HYPER_PROFILES_H */
