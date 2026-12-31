// SPDX-License-Identifier: GPL-2.0
/*
 * Hyper Kernel Performance & Power Profiles Engine
 * Target: Xiaomi Redmi Note 10S (rosemary / MT6785T / Helio G95)
 */

#define pr_fmt(fmt) "hyper_profiles: " fmt

#include <linux/cpu.h>
#include <linux/cpufreq.h>
#include <linux/dcache.h>
#include <linux/fb.h>
#include <linux/hyper_profiles.h>
#include <linux/init.h>
#include <linux/kobject.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/notifier.h>
#include <linux/power_supply.h>
#include <linux/sched/sysctl.h>
#include <linux/soc/mediatek/mtk-pm-qos.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/swap.h>
#include <linux/sysfs.h>
#include <linux/workqueue.h>
#include <linux/writeback.h>

#include <cpu_ctrl.h>
#include <helio-dvfsrc-opp.h>
#include <mtk_gpufreq.h>
#include <mtk_ppm_api.h>

#define HYPER_PROFILES_VERSION		"2.3"
#define HYPER_CLUSTER0_CPU		0
#define HYPER_CLUSTER1_CPU		6
#define HYPER_NUM_CLUSTERS		2
#define HYPER_BOOT_DELAY_MS		10000
#define HYPER_LOCK_POLL_MS		5000
#define HYPER_BATT_DEBOUNCE_MS		1000

extern const struct hyper_profile_desc hyper_profiles[HYPER_PROFILE_MAX];
extern void cpuhvfs_update_imax_state(unsigned int state) __weak;
extern void cpuhvfs_update_imax_thermal_state(unsigned int state) __weak;
extern void cpuhvfs_update_cci_mode(unsigned int mode, unsigned int use_id) __weak;
extern unsigned int dvfs_power_mode;
extern int tscpu_get_curr_temp(void) __weak;

/* Scheduler globals from kernel/sched/fair.c and extension/tuning.c */
extern unsigned int sysctl_sched_latency;
extern unsigned int normalized_sysctl_sched_latency;
extern unsigned int sysctl_sched_min_granularity;
extern unsigned int normalized_sysctl_sched_min_granularity;
extern unsigned int sysctl_sched_wakeup_granularity;
extern unsigned int normalized_sysctl_sched_wakeup_granularity;
#ifdef CONFIG_SCHED_DEBUG
extern unsigned int sysctl_sched_migration_cost;
#endif
#if defined(CONFIG_CPUSETS) && defined(CONFIG_MTK_SCHED_CPU_PREFER)
extern int set_sched_boost_type(int type);
#endif
#ifdef CONFIG_MTK_SCHED_BIG_TASK_MIGRATE
extern void set_sched_rotation_enable(bool enable);
#endif

static DEFINE_MUTEX(hp_lock);
static DEFINE_SPINLOCK(hp_gov_sync_lock);
static struct kobject *hp_kobj;
static struct workqueue_struct *hp_wq;
static struct work_struct hp_apply_work;
static struct work_struct hp_gov_sync_work;
static struct delayed_work hp_boot_work;
static struct delayed_work hp_lock_work;
static struct delayed_work hp_batt_work;
static unsigned int hp_gov_sync_pending;
static char hp_gov_sync_name[HYPER_NUM_CLUSTERS][CPUFREQ_NAME_LEN];
static bool hp_gov_auto_tune = true;
static bool hp_expose_in_cpufreq = true;
static bool hp_cpufreq_alias_mode;
static int hp_force_target = -1;

struct hp_cpufreq_alias {
	const char *alias;
	enum hyper_profile_id id;
};

static const struct hp_cpufreq_alias hp_cpufreq_aliases[] = {
	{ "hp_balanced",    HYPER_PROFILE_BALANCED },
	{ "hp_powersave",   HYPER_PROFILE_POWERSAVE },
	{ "hp_ultra_batt",  HYPER_PROFILE_ULTRA_BATTERY },
	{ "hp_performance", HYPER_PROFILE_PERFORMANCE },
	{ "hp_gaming",      HYPER_PROFILE_GAMING },
	{ "hp_gaming_max",  HYPER_PROFILE_GAMING_MAX },
	{ "hp_cool",        HYPER_PROFILE_COOL_MULTITASK },
	{ "hp_screen_off",  HYPER_PROFILE_SCREEN_OFF },
	{ "hp_strict_perf", HYPER_PROFILE_STRICT_PERF },
	{ "hp_static_max",  HYPER_PROFILE_STATIC_MAX },
};

static struct mtk_pm_qos_request hp_ddr_req;
static bool hp_ddr_req_ready;

static enum hyper_profile_id hp_user_profile = HYPER_PROFILE_PERFORMANCE;
static enum hyper_profile_id hp_effective_profile = HYPER_PROFILE_PERFORMANCE;
static int hp_screen_off_profile = HYPER_PROFILE_BALANCED;
static bool hp_auto_switch = true;
static bool hp_screen_is_off;
static bool hp_low_batt_active;
static bool hp_low_batt_dismissed;
static bool hp_internal_gov_change;
static bool hp_gov_exit_reset;
static unsigned int hp_low_batt_threshold = 0;	/* 0 = disabled */
static unsigned int hp_lock_mode;
static unsigned int hp_manual_lock_mode;
static int hp_last_imax_disabled = -1;
static int hp_last_cci_mode = -1;
static int hp_last_power_mode = -1;
static bool hp_thermal_relaxed;
static char hp_gov_override[CPUFREQ_NAME_LEN] = "auto";

static const char * const hp_valid_governors[] = {
	"auto",
	"schedutil",
	"conservative",
	"ondemand",
	"performance",
	"powersave",
};

static bool hp_is_valid_governor(const char *name)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(hp_valid_governors); i++) {
		if (!strcmp(name, hp_valid_governors[i]))
			return true;
	}
	return false;
}

static struct notifier_block hp_fb_nb;
static struct notifier_block hp_psy_nb;
static bool hp_fb_registered;
static bool hp_psy_registered;

static enum hyper_profile_id hp_compute_target_locked(void)
{
	if (hp_auto_switch && hp_screen_is_off &&
	    hp_screen_off_profile >= 0 &&
	    hp_screen_off_profile < HYPER_PROFILE_MAX)
		return (enum hyper_profile_id)hp_screen_off_profile;

	if (hp_low_batt_active && hp_low_batt_threshold > 0)
		return HYPER_PROFILE_POWERSAVE;

	return hp_user_profile;
}

static void hp_apply_cpu_and_ppm(const struct hyper_cpu_cfg *cpu)
{
	struct cpu_ctrl_data ctrl[HYPER_NUM_CLUSTERS];
	struct ppm_limit_data hard[HYPER_NUM_CLUSTERS];
	struct cpufreq_policy *pol;
	int cid, cpu_id;

	/* cpu_ctrl kicker cooperates cleanly with CFP & PowerHAL */
	ctrl[0].min = cpu->c0_min_khz;
	ctrl[0].max = cpu->c0_max_khz;
	ctrl[1].min = cpu->c1_min_khz;
	ctrl[1].max = cpu->c1_max_khz;
	update_userlimit_cpu_freq(CPU_KIR_HYPER_PROFILE,
				  HYPER_NUM_CLUSTERS, ctrl);

	/* Hard user limit caps max freq below PowerHAL while respecting thermal */
	hard[0].min = -1;
	hard[0].max = cpu->hard_max_c0_khz;
	hard[1].min = -1;
	hard[1].max = cpu->hard_max_c1_khz;
	mt_ppm_hard_userlimit_cpu_freq(HYPER_NUM_CLUSTERS, hard);

	/* SysBoost min floor for performance/gaming profiles */
	mt_ppm_sysboost_set_freq_limit(BOOST_BY_HYPER_PROFILE, 0,
				       cpu->sysboost_min_c0_khz, -1);
	mt_ppm_sysboost_set_freq_limit(BOOST_BY_HYPER_PROFILE, 1,
				       cpu->sysboost_min_c1_khz, -1);

	/* Also update cpufreq policy bounds for immediate visibility */
	for (cid = 0; cid < HYPER_NUM_CLUSTERS; cid++) {
		unsigned int min_f, max_f;

		cpu_id = (cid == 0) ? HYPER_CLUSTER0_CPU : HYPER_CLUSTER1_CPU;
		pol = cpufreq_cpu_get(cpu_id);
		if (!pol)
			continue;
		down_write(&pol->rwsem);
		min_f = (cid == 0) ? cpu->c0_min_khz : cpu->c1_min_khz;
		max_f = (cid == 0) ? cpu->c0_max_khz : cpu->c1_max_khz;
		if (min_f < pol->cpuinfo.min_freq)
			min_f = pol->cpuinfo.min_freq;
		if (max_f > pol->cpuinfo.max_freq)
			max_f = pol->cpuinfo.max_freq;
		if (min_f > max_f)
			min_f = max_f;
		if (pol->user_policy.min == min_f &&
		    pol->user_policy.max == max_f &&
		    pol->min == min_f &&
		    pol->max == max_f) {
			up_write(&pol->rwsem);
			cpufreq_cpu_put(pol);
			continue;
		}
		pol->user_policy.min = min_f;
		pol->user_policy.max = max_f;
		pol->min = min_f;
		pol->max = max_f;
		up_write(&pol->rwsem);
		cpufreq_update_policy(cpu_id);
		cpufreq_cpu_put(pol);
	}
}

static void hp_apply_gov_tunables(int cpu, const char *gov_name,
				  const struct hyper_sugov_cfg *sugov,
				  const struct hyper_cons_cfg *cons,
				  const struct hyper_ondemand_cfg *od)
{
	int ret;

	if (!strcmp(gov_name, "schedutil")) {
		ret = schedutil_set_tunables_ext(cpu,
						 sugov->up_rate_limit_us,
						 sugov->down_rate_limit_us,
						 sugov->hispeed_load,
						 sugov->hispeed_freq,
						 sugov->iowait_boost_enable,
						 sugov->iowait_boost_max);
		if (ret)
			pr_warn("cpu%d: schedutil tunables failed (%d)\n",
				cpu, ret);
	} else if (!strcmp(gov_name, "conservative")) {
		hyper_conservative_apply_cfg(cpu, cons);
	} else if (!strcmp(gov_name, "ondemand")) {
		hyper_ondemand_apply_cfg(cpu, od);
	}
}

static void hp_apply_gov_cluster(int cpu, const char *gov_name,
				 const struct hyper_sugov_cfg *sugov,
				 const struct hyper_cons_cfg *cons,
				 const struct hyper_ondemand_cfg *od)
{
	int ret;

	WRITE_ONCE(hp_internal_gov_change, true);
	ret = hyper_cpufreq_set_governor(cpu, gov_name);
	WRITE_ONCE(hp_internal_gov_change, false);
	if (ret) {
		pr_warn("cpu%d: failed to set governor %s (%d)\n",
			cpu, gov_name, ret);
		return;
	}

	hp_apply_gov_tunables(cpu, gov_name, sugov, cons, od);
}

static void hp_apply_cpuset(const struct hyper_cpuset_cfg *cs);
static void hp_apply_uclamp_stune(const struct hyper_uclamp_cfg *uc);
static void hp_apply_mem(const struct hyper_mem_cfg *mem);
static void hp_apply_sched(const struct hyper_sched_cfg *sc);
static void hp_apply_vm(const struct hyper_vm_cfg *vm);

static void hp_gov_sync_work_fn(struct work_struct *work)
{
	unsigned int pending;
	char names[HYPER_NUM_CLUSTERS][CPUFREQ_NAME_LEN];
	enum hyper_profile_id eff_id;
	const struct hyper_profile_desc *p;
	unsigned long flags;
	int c;
	bool do_exit_reset;

	spin_lock_irqsave(&hp_gov_sync_lock, flags);
	pending = hp_gov_sync_pending;
	hp_gov_sync_pending = 0;
	memcpy(names, hp_gov_sync_name, sizeof(names));
	spin_unlock_irqrestore(&hp_gov_sync_lock, flags);

	mutex_lock(&hp_lock);
	do_exit_reset = hp_gov_exit_reset;
	hp_gov_exit_reset = false;
	eff_id = hp_effective_profile;
	mutex_unlock(&hp_lock);

	if (do_exit_reset) {
		const struct hyper_profile_desc *bal =
			&hyper_profiles[HYPER_PROFILE_BALANCED];
		hp_apply_cpu_and_ppm(&bal->cpu);
		hp_apply_cpuset(&bal->cpuset);
		hp_apply_uclamp_stune(&bal->uclamp);
		hyper_ged_apply_profile(&bal->ged);
		if (cpuhvfs_update_cci_mode && hp_last_cci_mode != (int)bal->cci_mode) {
			hp_last_cci_mode = (int)bal->cci_mode;
			cpuhvfs_update_cci_mode(bal->cci_mode, 0);
		}
		if (hp_last_power_mode != (int)bal->power_mode) {
			hp_last_power_mode = (int)bal->power_mode;
			dvfs_power_mode = bal->power_mode;
		}
		hp_apply_mem(&bal->mem);
		hp_apply_sched(&bal->sched);
		hp_apply_vm(&bal->vm);
		eff_id = HYPER_PROFILE_BALANCED;
		mutex_lock(&hp_lock);
		hp_user_profile = HYPER_PROFILE_BALANCED;
		hp_effective_profile = HYPER_PROFILE_BALANCED;
		hp_low_batt_active = false;
		hp_low_batt_dismissed = true;
		mutex_unlock(&hp_lock);
		pr_info("direct governor exit reset limits/cpuset/GPU to balanced\n");
	}

	if (!pending || !READ_ONCE(hp_gov_auto_tune))
		return;

	p = &hyper_profiles[eff_id];
	for (c = 0; c < HYPER_NUM_CLUSTERS; c++) {
		int cpu;

		if (!(pending & BIT(c)))
			continue;
		cpu = (c == 0) ? HYPER_CLUSTER0_CPU : HYPER_CLUSTER1_CPU;
		hp_apply_gov_tunables(cpu, names[c],
				      c == 0 ? &p->gov.sugov_c0 : &p->gov.sugov_c1,
				      &p->gov.cons, &p->gov.ondemand);
		pr_info("auto-tuned cpu%d governor %s (profile=%s)\n",
			cpu, names[c], p->name);
	}
}

void hyper_profiles_on_gov_selected(int cpu, const char *gov_name)
{
	unsigned long flags;
	int cluster;

	if (!gov_name || !*gov_name)
		return;

	/* Direct real-governor selection leaves hp_* cpufreq display mode. */
	if (READ_ONCE(hp_internal_gov_change))
		return;

	if (xchg(&hp_cpufreq_alias_mode, false)) {
		if (READ_ONCE(hp_wq)) {
			mutex_lock(&hp_lock);
			hp_gov_exit_reset = true;
			mutex_unlock(&hp_lock);
		}
	}

	if (!READ_ONCE(hp_wq))
		return;

	if (READ_ONCE(hp_gov_auto_tune)) {
		cluster = (cpu >= HYPER_CLUSTER1_CPU) ? 1 : 0;
		spin_lock_irqsave(&hp_gov_sync_lock, flags);
		strlcpy(hp_gov_sync_name[cluster], gov_name,
			sizeof(hp_gov_sync_name[cluster]));
		hp_gov_sync_pending |= BIT(cluster);
		spin_unlock_irqrestore(&hp_gov_sync_lock, flags);
	}

	queue_work(hp_wq, &hp_gov_sync_work);
}
EXPORT_SYMBOL(hyper_profiles_on_gov_selected);

ssize_t hyper_profiles_get_cpufreq_gov(char *buf, ssize_t max_len)
{
	enum hyper_profile_id eff_id;
	int i;

	if (!READ_ONCE(hp_expose_in_cpufreq) ||
	    !READ_ONCE(hp_cpufreq_alias_mode) || max_len <= 2)
		return 0;

	eff_id = READ_ONCE(hp_effective_profile);
	for (i = 0; i < ARRAY_SIZE(hp_cpufreq_aliases); i++) {
		if (hp_cpufreq_aliases[i].id == eff_id)
			return scnprintf(buf, max_len, "%s\n",
					 hp_cpufreq_aliases[i].alias);
	}
	return 0;
}
EXPORT_SYMBOL(hyper_profiles_get_cpufreq_gov);

ssize_t hyper_profiles_append_avail_govs(char *buf, ssize_t cur_len,
					 ssize_t max_len)
{
	int i;

	if (!READ_ONCE(hp_expose_in_cpufreq) || cur_len >= max_len)
		return cur_len;

	for (i = 0; i < ARRAY_SIZE(hp_cpufreq_aliases); i++) {
		size_t need = strlen(hp_cpufreq_aliases[i].alias) + 1;

		if (cur_len + (ssize_t)need >= max_len)
			break;
		cur_len += scnprintf(buf + cur_len, max_len - cur_len,
				     "%s ", hp_cpufreq_aliases[i].alias);
	}
	return cur_len;
}
EXPORT_SYMBOL(hyper_profiles_append_avail_govs);

bool hyper_profiles_try_apply_by_name(const char *name)
{
	enum hyper_profile_id target = HYPER_PROFILE_MAX;
	unsigned long flags;
	int i;

	if (!name || !*name || !READ_ONCE(hp_wq))
		return false;

	for (i = 0; i < ARRAY_SIZE(hp_cpufreq_aliases); i++) {
		if (!strcmp(name, hp_cpufreq_aliases[i].alias)) {
			target = hp_cpufreq_aliases[i].id;
			break;
		}
	}
	if (target == HYPER_PROFILE_MAX) {
		for (i = 0; i < HYPER_PROFILE_MAX; i++) {
			if (i == HYPER_PROFILE_POWERSAVE ||
			    i == HYPER_PROFILE_PERFORMANCE)
				continue;
			if (!strcmp(name, hyper_profiles[i].name)) {
				target = (enum hyper_profile_id)i;
				break;
			}
		}
	}
	if (target == HYPER_PROFILE_MAX)
		return false;

	/* Drop any pending real-governor auto-tune so it cannot race us. */
	spin_lock_irqsave(&hp_gov_sync_lock, flags);
	hp_gov_sync_pending = 0;
	spin_unlock_irqrestore(&hp_gov_sync_lock, flags);

	mutex_lock(&hp_lock);
	hp_user_profile = target;
	strlcpy(hp_gov_override, "auto", sizeof(hp_gov_override));
	hp_low_batt_active = false;
	hp_low_batt_dismissed = true;
	hp_force_target = (int)target;
	WRITE_ONCE(hp_effective_profile, target);
	WRITE_ONCE(hp_cpufreq_alias_mode, true);
	mutex_unlock(&hp_lock);

	/* Apply synchronously (caller holds neither cpus_read_lock nor rwsem). */
	queue_work(hp_wq, &hp_apply_work);
	flush_work(&hp_apply_work);

	pr_info("cpufreq selector applied profile %d (%s) synchronously\n",
		target, hyper_profiles[target].name);
	return true;
}
EXPORT_SYMBOL(hyper_profiles_try_apply_by_name);

static void hp_apply_cpuset(const struct hyper_cpuset_cfg *cs)
{
	hyper_cpuset_set_cpus("top-app", cs->top_app);
	hyper_cpuset_set_cpus("foreground", cs->foreground);
	hyper_cpuset_set_cpus("background", cs->background);
	hyper_cpuset_set_cpus("system-background", cs->system_background);
	hyper_cpuset_set_cpus("restricted", cs->restricted);
	hyper_cpuset_set_cpus("camera-daemon", cs->camera_daemon);
	hyper_cpuset_set_cpus("dex2oat", cs->dex2oat);
}

static void hp_apply_uclamp_stune(const struct hyper_uclamp_cfg *uc)
{
	hyper_uclamp_set_global(uc->global_util_min,
				uc->global_util_max,
				uc->global_util_min_rt);

	hyper_uclamp_set_group("top-app", uc->top_app.min_pct,
			       uc->top_app.max_pct,
			       uc->top_app.latency_sensitive);
	hyper_uclamp_set_group("foreground", uc->foreground.min_pct,
			       uc->foreground.max_pct,
			       uc->foreground.latency_sensitive);
	hyper_uclamp_set_group("background", uc->background.min_pct,
			       uc->background.max_pct,
			       uc->background.latency_sensitive);
	hyper_uclamp_set_group("system-background",
			       uc->system_background.min_pct,
			       uc->system_background.max_pct,
			       uc->system_background.latency_sensitive);
	hyper_uclamp_set_group("camera-daemon", uc->camera_daemon.min_pct,
			       uc->camera_daemon.max_pct,
			       uc->camera_daemon.latency_sensitive);
	hyper_uclamp_set_group("rt", uc->rt.min_pct,
			       uc->rt.max_pct,
			       uc->rt.latency_sensitive);

	/* Optional SchedTune bridge when CONFIG_SCHED_TUNE=y */
	hyper_stune_set_group("top-app", uc->stune_top_app.boost,
			      uc->stune_top_app.prefer_idle);
	hyper_stune_set_group("foreground", uc->stune_foreground.boost,
			      uc->stune_foreground.prefer_idle);
	hyper_stune_set_group("background", uc->stune_background.boost,
			      uc->stune_background.prefer_idle);
}

static void hp_apply_mem(const struct hyper_mem_cfg *mem)
{
	if (hp_ddr_req_ready) {
		int opp = (mem->ddr_opp >= 0 && mem->ddr_opp < DDR_OPP_NUM) ?
			  mem->ddr_opp : MTK_PM_QOS_DDR_OPP_DEFAULT_VALUE;
		mtk_pm_qos_update_request(&hp_ddr_req, opp);
	}

	hyper_cm_mgr_set_profile(mem->cm_mgr_enable, mem->cm_mgr_disable_fb);
}

static void hp_apply_sched(const struct hyper_sched_cfg *sc)
{
#if defined(CONFIG_CPUSETS) && defined(CONFIG_MTK_SCHED_CPU_PREFER)
	set_sched_boost_type(sc->sched_boost_type);
#endif
#ifdef CONFIG_MTK_SCHED_BIG_TASK_MIGRATE
	set_sched_rotation_enable(sc->big_task_rotation ? true : false);
#endif
#ifdef CONFIG_SCHED_DEBUG
	sysctl_sched_migration_cost = sc->migration_cost_ns;
#endif
	sysctl_sched_latency = sc->latency_ns;
	normalized_sysctl_sched_latency = sc->latency_ns;
	sysctl_sched_min_granularity = sc->min_granularity_ns;
	normalized_sysctl_sched_min_granularity = sc->min_granularity_ns;
	sysctl_sched_wakeup_granularity = sc->wakeup_granularity_ns;
	normalized_sysctl_sched_wakeup_granularity = sc->wakeup_granularity_ns;

	hyper_ktch_set_profile(sc->touch_boost_enable,
			       sc->touch_boost_freq_khz);
	hyper_gbe_set_boost(sc->gbe_boost);
}

static void hp_apply_vm(const struct hyper_vm_cfg *vm)
{
	vm_swappiness = clamp_t(int, vm->swappiness, 0, 200);
	sysctl_vfs_cache_pressure = max_t(int, vm->vfs_cache_pressure, 1);
	vm_dirty_ratio = clamp_t(int, vm->dirty_ratio, 1, 100);
	dirty_background_ratio = clamp_t(int, vm->dirty_background_ratio, 1, 100);
	watermark_scale_factor = clamp_t(int, vm->watermark_scale_factor, 1, 1000);
}

int hyper_profiles_thermal_tier(void)
{
	enum hyper_profile_id eff = READ_ONCE(hp_effective_profile);

	if (eff >= 0 && eff < HYPER_PROFILE_MAX)
		return hyper_profiles[eff].thermal_tier;
	return HYPER_THERMAL_STOCK;
}
EXPORT_SYMBOL(hyper_profiles_thermal_tier);

static void hp_apply_imax(bool disable_imax)
{
	int want = disable_imax ? 1 : 0;

	if (hp_last_imax_disabled == want)
		return;
	hp_last_imax_disabled = want;
	if (cpuhvfs_update_imax_state)
		cpuhvfs_update_imax_state(disable_imax ? 0 : 2);
	if (cpuhvfs_update_imax_thermal_state)
		cpuhvfs_update_imax_thermal_state(disable_imax ? 0 : 1);
}

static void hp_apply_cci_and_power(unsigned int cci_mode, unsigned int power_mode)
{
	unsigned int cm = cci_mode ? 1U : 0U;
	unsigned int pm = power_mode < 4U ? power_mode : 0U;

	if (hp_last_cci_mode != (int)cm) {
		hp_last_cci_mode = (int)cm;
		if (cpuhvfs_update_cci_mode)
			cpuhvfs_update_cci_mode(cm, 0);
	}
	if (hp_last_power_mode != (int)pm) {
		hp_last_power_mode = (int)pm;
		dvfs_power_mode = pm;
	}
}

static unsigned int hp_effective_lock_mask_locked(void)
{
	return hp_manual_lock_mode |
	       hyper_profiles[hp_effective_profile].auto_lock_mode;
}

static unsigned int hp_effective_poll_ms_locked(void)
{
	unsigned int ms = hyper_profiles[hp_effective_profile].lock_poll_ms;

	return ms ? ms : HYPER_LOCK_POLL_MS;
}

static void hp_keep_big_cores_online_safe(const struct hyper_profile_desc *p)
{
	int cpu_id, tj = 0;

	if (p->thermal_tier < HYPER_THERMAL_STRICT)
		return;
	if (tscpu_get_curr_temp)
		tj = tscpu_get_curr_temp();
	if (tj >= 95000)
		return;
	for (cpu_id = HYPER_CLUSTER1_CPU; cpu_id < nr_cpu_ids; cpu_id++) {
		if (cpu_possible(cpu_id) && !cpu_online(cpu_id))
			cpu_up(cpu_id);
	}
}

static void hp_apply_profile_full(enum hyper_profile_id id, bool lock_only,
				  unsigned int lock_mask)
{
	const struct hyper_profile_desc *p = &hyper_profiles[id];
	struct hyper_cpu_cfg eff_cpu = p->cpu;
	int tj = 0;

	if (!lock_only || (lock_mask & HYPER_LOCK_PPM)) {
		if (tscpu_get_curr_temp)
			tj = tscpu_get_curr_temp();
		if (p->thermal_tier >= HYPER_THERMAL_STRICT) {
			if (tj >= 95000)
				hp_thermal_relaxed = true;
			else if (tj <= 89000)
				hp_thermal_relaxed = false;
		} else {
			hp_thermal_relaxed = false;
		}
		if (hp_thermal_relaxed) {
			eff_cpu.c0_min_khz = -1;
			eff_cpu.c1_min_khz = -1;
			eff_cpu.sysboost_min_c0_khz = -1;
			eff_cpu.sysboost_min_c1_khz = -1;
		}
		hp_keep_big_cores_online_safe(p);
		if (!lock_only) {
			hp_apply_imax(p->disable_imax);
			hp_apply_cci_and_power(p->cci_mode, p->power_mode);
		}
		hp_apply_cpu_and_ppm(&eff_cpu);
	}

	if (!lock_only) {
		char ov[CPUFREQ_NAME_LEN];
		const char *c0_gov, *c1_gov;

		mutex_lock(&hp_lock);
		strlcpy(ov, hp_gov_override, sizeof(ov));
		mutex_unlock(&hp_lock);

		c0_gov = strcmp(ov, "auto") ? ov : p->gov.c0_gov;
		c1_gov = strcmp(ov, "auto") ? ov : p->gov.c1_gov;

		hp_apply_gov_cluster(HYPER_CLUSTER0_CPU, c0_gov,
				     &p->gov.sugov_c0, &p->gov.cons,
				     &p->gov.ondemand);
		hp_apply_gov_cluster(HYPER_CLUSTER1_CPU, c1_gov,
				     &p->gov.sugov_c1, &p->gov.cons,
				     &p->gov.ondemand);
	}

	if (!lock_only || (lock_mask & HYPER_LOCK_CPUSET))
		hp_apply_cpuset(&p->cpuset);

	if (!lock_only || (lock_mask & HYPER_LOCK_UCLAMP))
		hp_apply_uclamp_stune(&p->uclamp);

	if (!lock_only || (lock_mask & HYPER_LOCK_GED))
		hyper_ged_apply_profile(&p->ged);

	if (!lock_only) {
		hp_apply_mem(&p->mem);
		hp_apply_sched(&p->sched);
		hp_apply_vm(&p->vm);
		pr_info("applied profile %d (%s) imax=%s cci=%u pm=%u tier=%d lock=0x%x\n",
			p->id, p->name, p->disable_imax ? "off" : "mpmm",
			p->cci_mode, p->power_mode, p->thermal_tier,
			hp_manual_lock_mode | p->auto_lock_mode);
	}
}

static void hp_reschedule_lock_work(void)
{
	unsigned int mask, ms;

	mutex_lock(&hp_lock);
	mask = hp_effective_lock_mask_locked();
	hp_lock_mode = mask;
	ms = hp_effective_poll_ms_locked();
	mutex_unlock(&hp_lock);

	if (mask)
		mod_delayed_work(hp_wq, &hp_lock_work,
				  msecs_to_jiffies(ms));
	else
		cancel_delayed_work(&hp_lock_work);
}

static void hp_apply_work_fn(struct work_struct *work)
{
	enum hyper_profile_id target;

	mutex_lock(&hp_lock);
	if (hp_force_target >= 0 && hp_force_target < HYPER_PROFILE_MAX) {
		target = (enum hyper_profile_id)hp_force_target;
		hp_force_target = -1;
	} else {
		target = hp_compute_target_locked();
	}
	WRITE_ONCE(hp_effective_profile, target);
	mutex_unlock(&hp_lock);

	hp_apply_profile_full(target, false, 0);
	hp_reschedule_lock_work();
}

static void hp_boot_work_fn(struct work_struct *work)
{
	queue_work(hp_wq, &hp_apply_work);
}

static void hp_lock_work_fn(struct work_struct *work)
{
	enum hyper_profile_id target;
	unsigned int mask, ms;

	mutex_lock(&hp_lock);
	target = hp_effective_profile;
	mask = hp_effective_lock_mask_locked();
	hp_lock_mode = mask;
	ms = hp_effective_poll_ms_locked();
	mutex_unlock(&hp_lock);

	if (!mask)
		return;

	hp_apply_profile_full(target, true, mask);
	queue_delayed_work(hp_wq, &hp_lock_work,
			   msecs_to_jiffies(ms));
}

static void hp_batt_work_fn(struct work_struct *work)
{
	struct power_supply *psy;
	union power_supply_propval cap = { .intval = 100 };
	union power_supply_propval st = { .intval = POWER_SUPPLY_STATUS_UNKNOWN };
	bool charging, should_fallback, changed = false;

	psy = power_supply_get_by_name("battery");
	if (!psy)
		return;

	if (power_supply_get_property(psy, POWER_SUPPLY_PROP_CAPACITY, &cap)) {
		power_supply_put(psy);
		return;
	}
	power_supply_get_property(psy, POWER_SUPPLY_PROP_STATUS, &st);
	power_supply_put(psy);

	charging = (st.intval == POWER_SUPPLY_STATUS_CHARGING ||
		    st.intval == POWER_SUPPLY_STATUS_FULL);

	mutex_lock(&hp_lock);
	if (charging || hp_low_batt_threshold == 0 ||
	    cap.intval > (int)hp_low_batt_threshold)
		hp_low_batt_dismissed = false;

	if (!hp_low_batt_dismissed && hp_low_batt_threshold > 0 && !charging &&
	    cap.intval <= (int)hp_low_batt_threshold)
		should_fallback = true;
	else
		should_fallback = false;

	if (should_fallback != hp_low_batt_active) {
		hp_low_batt_active = should_fallback;
		changed = true;
	}
	mutex_unlock(&hp_lock);

	if (changed) {
		pr_info("low battery fallback %s (cap=%d%%, charging=%d)\n",
			should_fallback ? "ON" : "OFF",
			cap.intval, charging ? 1 : 0);
		queue_work(hp_wq, &hp_apply_work);
	}
}

static int hp_fb_notifier_cb(struct notifier_block *self,
			     unsigned long event, void *data)
{
	struct fb_event *evdata = data;
	int *blank;
	bool off, changed = false;

	if (event != FB_EVENT_BLANK || !evdata || !evdata->data)
		return 0;

	blank = evdata->data;
	if (*blank == FB_BLANK_UNBLANK)
		off = false;
	else if (*blank == FB_BLANK_POWERDOWN)
		off = true;
	else
		return 0;

	mutex_lock(&hp_lock);
	if (hp_screen_is_off != off) {
		hp_screen_is_off = off;
		changed = hp_auto_switch;
	}
	mutex_unlock(&hp_lock);

	if (changed)
		queue_work(hp_wq, &hp_apply_work);

	return 0;
}

static int hp_psy_notifier_cb(struct notifier_block *self,
			      unsigned long event, void *data)
{
	struct power_supply *psy = data;

	if (event != PSY_EVENT_PROP_CHANGED || !psy || !psy->desc)
		return 0;

	if (psy->desc->type == POWER_SUPPLY_TYPE_BATTERY)
		mod_delayed_work(hp_wq, &hp_batt_work,
				 msecs_to_jiffies(HYPER_BATT_DEBOUNCE_MS));

	return 0;
}

/* =========================== Sysfs Interface =========================== */

static ssize_t active_profile_show(struct kobject *kobj,
				   struct kobj_attribute *attr, char *buf)
{
	enum hyper_profile_id user_id, eff_id;

	mutex_lock(&hp_lock);
	user_id = hp_user_profile;
	eff_id = hp_effective_profile;
	mutex_unlock(&hp_lock);

	return scnprintf(buf, PAGE_SIZE, "%d (%s) [effective: %d (%s)]\n",
			 user_id, hyper_profiles[user_id].name,
			 eff_id, hyper_profiles[eff_id].name);
}

static ssize_t active_profile_store(struct kobject *kobj,
				    struct kobj_attribute *attr,
				    const char *buf, size_t count)
{
	char name[32];
	int id = -1;
	int i;

	if (count == 0 || count >= sizeof(name))
		return -EINVAL;

	strlcpy(name, buf, sizeof(name));
	strim(name);

	if (kstrtoint(name, 10, &id) != 0) {
		for (i = 0; i < HYPER_PROFILE_MAX; i++) {
			if (!strcmp(name, hyper_profiles[i].name)) {
				id = i;
				break;
			}
		}
	}

	if (id < 0 || id >= HYPER_PROFILE_MAX)
		return -EINVAL;

	mutex_lock(&hp_lock);
	hp_user_profile = (enum hyper_profile_id)id;
	hp_low_batt_active = false;
	hp_low_batt_dismissed = true;
	mutex_unlock(&hp_lock);

	queue_work(hp_wq, &hp_apply_work);
	return count;
}

static ssize_t available_profiles_show(struct kobject *kobj,
				       struct kobj_attribute *attr, char *buf)
{
	ssize_t len = 0;
	int i;

	for (i = 0; i < HYPER_PROFILE_MAX; i++) {
		len += scnprintf(buf + len, PAGE_SIZE - len,
				 "%d: %s [%s/%s] - %s\n",
				 hyper_profiles[i].id,
				 hyper_profiles[i].name,
				 hyper_profiles[i].gov.c0_gov,
				 hyper_profiles[i].gov.c1_gov,
				 hyper_profiles[i].description);
	}
	return len;
}

static ssize_t screen_off_profile_show(struct kobject *kobj,
				       struct kobj_attribute *attr, char *buf)
{
	int val;

	mutex_lock(&hp_lock);
	val = hp_screen_off_profile;
	mutex_unlock(&hp_lock);

	return scnprintf(buf, PAGE_SIZE, "%d\n", val);
}

static ssize_t screen_off_profile_store(struct kobject *kobj,
					struct kobj_attribute *attr,
					const char *buf, size_t count)
{
	int val;

	if (kstrtoint(buf, 10, &val) || val < -1 || val >= HYPER_PROFILE_MAX)
		return -EINVAL;

	mutex_lock(&hp_lock);
	hp_screen_off_profile = val;
	mutex_unlock(&hp_lock);

	return count;
}

static ssize_t auto_switch_show(struct kobject *kobj,
				struct kobj_attribute *attr, char *buf)
{
	bool en;

	mutex_lock(&hp_lock);
	en = hp_auto_switch;
	mutex_unlock(&hp_lock);

	return scnprintf(buf, PAGE_SIZE, "%u\n", en ? 1 : 0);
}

static ssize_t auto_switch_store(struct kobject *kobj,
				 struct kobj_attribute *attr,
				 const char *buf, size_t count)
{
	bool en;

	if (kstrtobool(buf, &en))
		return -EINVAL;

	mutex_lock(&hp_lock);
	hp_auto_switch = en;
	mutex_unlock(&hp_lock);

	queue_work(hp_wq, &hp_apply_work);
	return count;
}

static ssize_t low_batt_threshold_show(struct kobject *kobj,
				       struct kobj_attribute *attr, char *buf)
{
	unsigned int val;

	mutex_lock(&hp_lock);
	val = hp_low_batt_threshold;
	mutex_unlock(&hp_lock);

	return scnprintf(buf, PAGE_SIZE, "%u\n", val);
}

static ssize_t low_batt_threshold_store(struct kobject *kobj,
					struct kobj_attribute *attr,
					const char *buf, size_t count)
{
	unsigned int val;

	if (kstrtouint(buf, 10, &val) || val > 50)
		return -EINVAL;

	mutex_lock(&hp_lock);
	hp_low_batt_threshold = val;
	hp_low_batt_dismissed = false;
	if (!val)
		hp_low_batt_active = false;
	mutex_unlock(&hp_lock);

	if (val)
		mod_delayed_work(hp_wq, &hp_batt_work, 0);
	else
		queue_work(hp_wq, &hp_apply_work);

	return count;
}

static ssize_t lock_mode_show(struct kobject *kobj,
			      struct kobj_attribute *attr, char *buf)
{
	unsigned int mask;

	mutex_lock(&hp_lock);
	mask = hp_lock_mode;
	mutex_unlock(&hp_lock);

	return scnprintf(buf, PAGE_SIZE, "0x%x\n", mask);
}

static ssize_t lock_mode_store(struct kobject *kobj,
			       struct kobj_attribute *attr,
			       const char *buf, size_t count)
{
	unsigned int mask;

	if (kstrtouint(buf, 0, &mask) || (mask & ~HYPER_LOCK_ALL))
		return -EINVAL;

	mutex_lock(&hp_lock);
	hp_manual_lock_mode = mask;
	hp_lock_mode = hp_effective_lock_mask_locked();
	mutex_unlock(&hp_lock);

	hp_reschedule_lock_work();
	return count;
}

static ssize_t reapply_store(struct kobject *kobj,
			     struct kobj_attribute *attr,
			     const char *buf, size_t count)
{
	bool trigger;

	if (kstrtobool(buf, &trigger))
		return -EINVAL;

	if (trigger)
		queue_work(hp_wq, &hp_apply_work);

	return count;
}

static ssize_t governor_override_show(struct kobject *kobj,
				      struct kobj_attribute *attr, char *buf)
{
	char ov[CPUFREQ_NAME_LEN];

	mutex_lock(&hp_lock);
	strlcpy(ov, hp_gov_override, sizeof(ov));
	mutex_unlock(&hp_lock);

	return scnprintf(buf, PAGE_SIZE, "%s\n", ov);
}

static ssize_t governor_override_store(struct kobject *kobj,
				       struct kobj_attribute *attr,
				       const char *buf, size_t count)
{
	char name[CPUFREQ_NAME_LEN];

	if (count == 0 || count >= sizeof(name))
		return -EINVAL;

	strlcpy(name, buf, sizeof(name));
	strim(name);

	if (!hp_is_valid_governor(name))
		return -EINVAL;

	mutex_lock(&hp_lock);
	strlcpy(hp_gov_override, name, sizeof(hp_gov_override));
	if (strcmp(name, "auto"))
		WRITE_ONCE(hp_cpufreq_alias_mode, false);
	mutex_unlock(&hp_lock);

	queue_work(hp_wq, &hp_apply_work);
	return count;
}

static ssize_t available_governors_show(struct kobject *kobj,
					struct kobj_attribute *attr, char *buf)
{
	ssize_t len = 0;
	int i;

	for (i = 0; i < ARRAY_SIZE(hp_valid_governors); i++) {
		len += scnprintf(buf + len, PAGE_SIZE - len, "%s%s",
				 i ? " " : "", hp_valid_governors[i]);
	}
	len += scnprintf(buf + len, PAGE_SIZE - len, "\n");
	return len;
}

static ssize_t governor_params_show(struct kobject *kobj,
				    struct kobj_attribute *attr, char *buf)
{
	struct cpufreq_policy *pol;
	struct hyper_cons_cfg cons;
	struct hyper_ondemand_cfg od;
	char gov_name[CPUFREQ_NAME_LEN];
	ssize_t len = 0;
	int cid, cpu;
	unsigned int up = 0, down = 0, hl = 0, hf = 0, iow_max = 0;
	bool iow_en = false;

	for (cid = 0; cid < HYPER_NUM_CLUSTERS; cid++) {
		cpu = (cid == 0) ? HYPER_CLUSTER0_CPU : HYPER_CLUSTER1_CPU;
		pol = cpufreq_cpu_get(cpu);
		if (!pol) {
			len += scnprintf(buf + len, PAGE_SIZE - len,
					 "cluster%d (cpu%d): offline\n", cid, cpu);
			continue;
		}
		strlcpy(gov_name, pol->governor ? pol->governor->name : "none",
			sizeof(gov_name));
		len += scnprintf(buf + len, PAGE_SIZE - len,
				 "cluster%d (cpu%d): gov=%s min=%u max=%u cur=%u\n",
				 cid, cpu, gov_name,
				 pol->min, pol->max, pol->cur);
		cpufreq_cpu_put(pol);

		if (!strcmp(gov_name, "schedutil") &&
		    !schedutil_get_tunables_ext(cpu, &up, &down, &hl, &hf,
						&iow_en, &iow_max)) {
			len += scnprintf(buf + len, PAGE_SIZE - len,
					 "  schedutil: up=%u down=%u hispeed_load=%u hispeed_freq=%u iowait_en=%u iowait_max=%u\n",
					 up, down, hl, hf,
					 iow_en ? 1 : 0, iow_max);
		} else if (!strcmp(gov_name, "conservative") &&
			   !hyper_conservative_get_cfg(cpu, &cons)) {
			len += scnprintf(buf + len, PAGE_SIZE - len,
					 "  conservative: rate=%u up=%u down=%u step=%u down_factor=%u ignore_nice=%u\n",
					 cons.sampling_rate, cons.up_threshold,
					 cons.down_threshold, cons.freq_step,
					 cons.sampling_down_factor,
					 cons.ignore_nice_load);
		} else if (!strcmp(gov_name, "ondemand") &&
			   !hyper_ondemand_get_cfg(cpu, &od)) {
			len += scnprintf(buf + len, PAGE_SIZE - len,
					 "  ondemand: rate=%u up=%u io_busy=%u down_factor=%u powersave_bias=%u ignore_nice=%u\n",
					 od.sampling_rate, od.up_threshold,
					 od.io_is_busy, od.sampling_down_factor,
					 od.powersave_bias, od.ignore_nice_load);
		} else if (!strcmp(gov_name, "performance")) {
			len += scnprintf(buf + len, PAGE_SIZE - len,
					 "  performance: pinned at policy max\n");
		} else if (!strcmp(gov_name, "powersave")) {
			len += scnprintf(buf + len, PAGE_SIZE - len,
					 "  powersave: pinned at policy min\n");
		}
	}
	return len;
}

static ssize_t gov_auto_tune_show(struct kobject *kobj,
				  struct kobj_attribute *attr, char *buf)
{
	return scnprintf(buf, PAGE_SIZE, "%u\n",
			 READ_ONCE(hp_gov_auto_tune) ? 1 : 0);
}

static ssize_t gov_auto_tune_store(struct kobject *kobj,
				   struct kobj_attribute *attr,
				   const char *buf, size_t count)
{
	bool en;

	if (kstrtobool(buf, &en))
		return -EINVAL;

	WRITE_ONCE(hp_gov_auto_tune, en);
	return count;
}

static ssize_t expose_in_cpufreq_show(struct kobject *kobj,
				      struct kobj_attribute *attr, char *buf)
{
	return scnprintf(buf, PAGE_SIZE, "%u\n",
			 READ_ONCE(hp_expose_in_cpufreq) ? 1 : 0);
}

static ssize_t expose_in_cpufreq_store(struct kobject *kobj,
				       struct kobj_attribute *attr,
				       const char *buf, size_t count)
{
	bool en;

	if (kstrtobool(buf, &en))
		return -EINVAL;

	WRITE_ONCE(hp_expose_in_cpufreq, en);
	return count;
}

static ssize_t status_show(struct kobject *kobj,
			   struct kobj_attribute *attr, char *buf)
{
	const struct hyper_profile_desc *p;
	struct cpufreq_policy *pol;
	enum hyper_profile_id eff_id, user_id;
	unsigned int lock_mask, batt_th;
	char ov[CPUFREQ_NAME_LEN];
	char live_c0[CPUFREQ_NAME_LEN], live_c1[CPUFREQ_NAME_LEN];
	const char *eff_c0_gov, *eff_c1_gov;
	bool auto_sw, scr_off, lb_act, auto_tune;
	ssize_t len = 0;

	mutex_lock(&hp_lock);
	user_id = hp_user_profile;
	eff_id = hp_effective_profile;
	auto_sw = hp_auto_switch;
	scr_off = hp_screen_is_off;
	lb_act = hp_low_batt_active;
	batt_th = hp_low_batt_threshold;
	lock_mask = hp_lock_mode;
	strlcpy(ov, hp_gov_override, sizeof(ov));
	mutex_unlock(&hp_lock);
	auto_tune = READ_ONCE(hp_gov_auto_tune);

	p = &hyper_profiles[eff_id];
	eff_c0_gov = strcmp(ov, "auto") ? ov : p->gov.c0_gov;
	eff_c1_gov = strcmp(ov, "auto") ? ov : p->gov.c1_gov;
	strlcpy(live_c0, eff_c0_gov, sizeof(live_c0));
	strlcpy(live_c1, eff_c1_gov, sizeof(live_c1));
	pol = cpufreq_cpu_get(HYPER_CLUSTER0_CPU);
	if (pol) {
		if (pol->governor)
			strlcpy(live_c0, pol->governor->name, sizeof(live_c0));
		cpufreq_cpu_put(pol);
	}
	pol = cpufreq_cpu_get(HYPER_CLUSTER1_CPU);
	if (pol) {
		if (pol->governor)
			strlcpy(live_c1, pol->governor->name, sizeof(live_c1));
		cpufreq_cpu_put(pol);
	}
	len += scnprintf(buf + len, PAGE_SIZE - len,
			 "version: %s\n"
			 "user_profile: %d (%s)\n"
			 "effective_profile: %d (%s)\n"
			 "governor_override: %s\n"
			 "gov_auto_tune: %u\n"
			 "cpufreq_alias_mode: %u\n"
			 "auto_switch: %u (screen_off=%u, low_batt=%u, th=%u%%)\n"
			 "lock_mode: 0x%x\n",
			 HYPER_PROFILES_VERSION,
			 user_id, hyper_profiles[user_id].name,
			 eff_id, p->name,
			 ov, auto_tune ? 1 : 0,
			 READ_ONCE(hp_cpufreq_alias_mode) ? 1 : 0,
			 auto_sw ? 1 : 0, scr_off ? 1 : 0,
			 lb_act ? 1 : 0, batt_th, lock_mask);

	len += scnprintf(buf + len, PAGE_SIZE - len,
			 "imax: %s cci_mode: %u power_mode: %u thermal_tier: %d auto_lock: 0x%x poll_ms: %u\n"
			 "cpu_c0: %d-%d kHz (hard_max=%d, sysboost_min=%d) gov=%s\n"
			 "cpu_c1: %d-%d kHz (hard_max=%d, sysboost_min=%d) gov=%s\n",
			 p->disable_imax ? "off" : "mpmm", p->cci_mode, p->power_mode, p->thermal_tier,
			 p->auto_lock_mode, p->lock_poll_ms ? p->lock_poll_ms : HYPER_LOCK_POLL_MS,
			 p->cpu.c0_min_khz, p->cpu.c0_max_khz,
			 p->cpu.hard_max_c0_khz, p->cpu.sysboost_min_c0_khz,
			 live_c0,
			 p->cpu.c1_min_khz, p->cpu.c1_max_khz,
			 p->cpu.hard_max_c1_khz, p->cpu.sysboost_min_c1_khz,
			 live_c1);

	len += scnprintf(buf + len, PAGE_SIZE - len,
			 "gpu_live: cur=%u kHz thermal_limit=%u kHz (opp %u..%u, mode=%d, fb=%d, tb=%d, step=0x%x)\n",
			 mt_gpufreq_get_cur_freq(),
			 mt_gpufreq_get_thermal_limit_freq(),
			 p->ged.min_opp_idx, p->ged.max_opp_idx,
			 p->ged.tuning_mode, p->ged.dvfs_margin_value,
			 p->ged.timer_base_dvfs_margin,
			 p->ged.loading_base_dvfs_step);

	len += scnprintf(buf + len, PAGE_SIZE - len,
			 "mem: ddr_opp=%d cm_mgr=%d disable_fb=%d\n"
			 "sched: boost=%d rot=%d lat=%u min_g=%u wake_g=%u touch=%d/%d gbe=%d\n"
			 "vm: swappiness=%d vfs_cache=%d dirty=%d/%d wm=%d\n",
			 p->mem.ddr_opp, p->mem.cm_mgr_enable,
			 p->mem.cm_mgr_disable_fb,
			 p->sched.sched_boost_type, p->sched.big_task_rotation,
			 sysctl_sched_latency, sysctl_sched_min_granularity,
			 sysctl_sched_wakeup_granularity,
			 p->sched.touch_boost_enable,
			 p->sched.touch_boost_freq_khz,
			 p->sched.gbe_boost,
			 vm_swappiness, sysctl_vfs_cache_pressure,
			 vm_dirty_ratio, dirty_background_ratio,
			 watermark_scale_factor);

	return len;
}

static ssize_t version_show(struct kobject *kobj,
			    struct kobj_attribute *attr, char *buf)
{
	return scnprintf(buf, PAGE_SIZE, "%s\n", HYPER_PROFILES_VERSION);
}

static struct kobj_attribute attr_active_profile = __ATTR_RW(active_profile);
static struct kobj_attribute attr_available_profiles = __ATTR_RO(available_profiles);
static struct kobj_attribute attr_screen_off_profile = __ATTR_RW(screen_off_profile);
static struct kobj_attribute attr_auto_switch = __ATTR_RW(auto_switch);
static struct kobj_attribute attr_low_batt_threshold = __ATTR_RW(low_batt_threshold);
static struct kobj_attribute attr_lock_mode = __ATTR_RW(lock_mode);
static struct kobj_attribute attr_reapply = __ATTR_WO(reapply);
static struct kobj_attribute attr_governor_override = __ATTR_RW(governor_override);
static struct kobj_attribute attr_gov_auto_tune = __ATTR_RW(gov_auto_tune);
static struct kobj_attribute attr_expose_in_cpufreq = __ATTR_RW(expose_in_cpufreq);
static struct kobj_attribute attr_available_governors = __ATTR_RO(available_governors);
static struct kobj_attribute attr_governor_params = __ATTR_RO(governor_params);
static struct kobj_attribute attr_status = __ATTR_RO(status);
static struct kobj_attribute attr_version = __ATTR_RO(version);

static struct attribute *hp_attrs[] = {
	&attr_active_profile.attr,
	&attr_available_profiles.attr,
	&attr_screen_off_profile.attr,
	&attr_auto_switch.attr,
	&attr_low_batt_threshold.attr,
	&attr_lock_mode.attr,
	&attr_reapply.attr,
	&attr_governor_override.attr,
	&attr_gov_auto_tune.attr,
	&attr_expose_in_cpufreq.attr,
	&attr_available_governors.attr,
	&attr_governor_params.attr,
	&attr_status.attr,
	&attr_version.attr,
	NULL,
};

static const struct attribute_group hp_attr_group = {
	.attrs = hp_attrs,
};

static int __init hyper_profiles_init(void)
{
	int ret;

	hp_wq = alloc_ordered_workqueue("hyper_profiles", 0);
	if (!hp_wq)
		return -ENOMEM;

	INIT_WORK(&hp_apply_work, hp_apply_work_fn);
	INIT_WORK(&hp_gov_sync_work, hp_gov_sync_work_fn);
	INIT_DELAYED_WORK(&hp_boot_work, hp_boot_work_fn);
	INIT_DELAYED_WORK(&hp_lock_work, hp_lock_work_fn);
	INIT_DELAYED_WORK(&hp_batt_work, hp_batt_work_fn);

	mtk_pm_qos_add_request(&hp_ddr_req, MTK_PM_QOS_DDR_OPP,
			       MTK_PM_QOS_DDR_OPP_DEFAULT_VALUE);
	hp_ddr_req_ready = true;

	hp_kobj = kobject_create_and_add("hyper_profiles", kernel_kobj);
	if (!hp_kobj) {
		ret = -ENOMEM;
		goto err_wq;
	}

	ret = sysfs_create_group(hp_kobj, &hp_attr_group);
	if (ret)
		goto err_kobj;

	hp_fb_nb.notifier_call = hp_fb_notifier_cb;
	if (!fb_register_client(&hp_fb_nb))
		hp_fb_registered = true;

	hp_psy_nb.notifier_call = hp_psy_notifier_cb;
	if (!power_supply_reg_notifier(&hp_psy_nb))
		hp_psy_registered = true;

	queue_delayed_work(hp_wq, &hp_boot_work,
			   msecs_to_jiffies(HYPER_BOOT_DELAY_MS));

	pr_info("initialized v%s (%d profiles)\n",
		HYPER_PROFILES_VERSION, HYPER_PROFILE_MAX);
	return 0;

err_kobj:
	kobject_put(hp_kobj);
	hp_kobj = NULL;
err_wq:
	if (hp_ddr_req_ready) {
		mtk_pm_qos_remove_request(&hp_ddr_req);
		hp_ddr_req_ready = false;
	}
	destroy_workqueue(hp_wq);
	hp_wq = NULL;
	return ret;
}

static void __exit hyper_profiles_exit(void)
{
	if (hp_fb_registered)
		fb_unregister_client(&hp_fb_nb);
	if (hp_psy_registered)
		power_supply_unreg_notifier(&hp_psy_nb);

	cancel_delayed_work_sync(&hp_boot_work);
	cancel_delayed_work_sync(&hp_lock_work);
	cancel_delayed_work_sync(&hp_batt_work);
	cancel_work_sync(&hp_apply_work);
	cancel_work_sync(&hp_gov_sync_work);

	if (hp_kobj) {
		sysfs_remove_group(hp_kobj, &hp_attr_group);
		kobject_put(hp_kobj);
	}
	if (hp_ddr_req_ready)
		mtk_pm_qos_remove_request(&hp_ddr_req);
	if (hp_wq)
		destroy_workqueue(hp_wq);
}

late_initcall(hyper_profiles_init);
module_exit(hyper_profiles_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Hyper Kernel Performance & Power Profiles for Rosemary");
