import { useState, useEffect, useId, useRef } from "react"
import { useGetConfigs, useUpdateConfigs, useResetConfigs, useReloadConfigs, useUpdateHomeReality } from "@/apis/config"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { PiSpinner } from "react-icons/pi"
import { IoSave, IoChevronForward } from "react-icons/io5"
import { useNavigate } from "react-router-dom"
import { useLanguageStore } from "../store/useLanguageStore"

/**
 * Renders independent account/WARP and IPv6 connection settings forms.
 * @returns {JSX.Element} Settings controls and their asynchronous apply feedback.
 */
export function SettingsCard() {
    const { data: config, refresh } = useGetConfigs()
    const { trigger: updateConfigs, loading: updating } = useUpdateConfigs()
    const { trigger: resetConfigs, loading: resetting } = useResetConfigs()
    const { trigger: reloadConfigs } = useReloadConfigs()
    const { trigger: updateHomeReality, loading: applyingHome } = useUpdateHomeReality()
    const homeFormId = useId()
    const homeRequestPending = useRef(false)
    const navigate = useNavigate()
    const { t } = useLanguageStore()

    // ========================================================================
    // 1. SETTINGS STATE
    // ========================================================================

	const [username, setUsername] = useState('')
	const [password, setPassword] = useState('')
	const [warpEnabled, setWarpEnabled] = useState(false)
    const [homeEnabled, setHomeEnabled] = useState(false)
    const [homeAddress, setHomeAddress] = useState('')
    const [homePort, setHomePort] = useState('24443')
    const [homeStatus, setHomeStatus] = useState(null)
    const [applyState, setApplyState] = useState('ready')
    const [homeFeedback, setHomeFeedback] = useState(null)

	useEffect(() => {
		if (config) {
			setUsername(config.username || '')
			setPassword(config.password || '')
			setWarpEnabled(!!config.warp_enabled)
		}
	}, [config?.username, config?.password, config?.warp_enabled])

    useEffect(() => {
        if (config?.home_reality) {
            setHomeEnabled(config.home_reality.enabled)
            setHomeAddress(config.home_reality.listen_ipv6 || '')
            setHomePort(String(config.home_reality.listen_port || 24443))
            setHomeStatus(config.home_reality)
            setApplyState(config.apply_state || 'ready')
        }
    }, [config?.home_reality, config?.apply_state])

    // ========================================================================
    // 2. INDEPENDENT SETTINGS ACTIONS
    // ========================================================================
    const handleHomeSave = async (event) => {
        event.preventDefault()
        if (homeRequestPending.current) return
        homeRequestPending.current = true
        setHomeFeedback(null)
        try {
            const payload = homeEnabled
                ? { enabled: true, listen_ipv6: homeAddress.trim(), listen_port: Number(homePort) }
                : { enabled: false }
            const result = await updateHomeReality(payload)
            setHomeStatus(result.home_reality)
            setHomeEnabled(result.home_reality.enabled)
            setHomeAddress(result.home_reality.listen_ipv6 || '')
            setHomePort(String(result.home_reality.listen_port || 24443))
            setApplyState(result.apply_state)
            setHomeFeedback({ success: true })
        } catch (error) {
            setHomeFeedback({ message: error.message, restored: error.restored })
            if (error.restored === false) {
                setHomeStatus(status => status ? { ...status, active: false } : status)
                setApplyState('degraded')
            }
            await refresh().catch(() => {})
        } finally {
            homeRequestPending.current = false
        }
    }

	const handleSave = async () => {
		await updateConfigs({ username, password, warp_enabled: warpEnabled })
		await reloadConfigs()
		await refresh()
	}

    const handleReset = async () => {
        if (window.confirm(t('factory_reset_confirm'))) {
            await resetConfigs()
            navigate('/start')
        }
    }

    // ========================================================================
    // 3. SETTINGS CONTROLS
    // ========================================================================
    return (
        <div className='space-y-6'>
            <div className='space-y-4'>
                <h3 className="font-medium text-sm text-gray-500">{t('basic_settings')}</h3>
                <div className="grid grid-cols-1 gap-4">
                    <div>
                        <label className="block text-sm font-medium mb-1">{t('admin_username')}</label>
                        <Input
                            value={username}
                            onChange={e => setUsername(e.target.value)}
                            placeholder={t('admin_username_placeholder')}
                        />
                    </div>
					<div>
						<label className="block text-sm font-medium mb-1">{t('admin_password')}</label>
						<Input
							type="password"
							value={password}
							onChange={e => setPassword(e.target.value)}
							placeholder={t('admin_password_placeholder')}
						/>
					</div>
					<div className="flex items-center gap-2 mt-2">
						<input
							type="checkbox"
							id="warp_enabled"
							checked={warpEnabled}
							onChange={e => setWarpEnabled(e.target.checked)}
							className="w-4 h-4 text-blue-600 bg-gray-100 border-gray-300 rounded focus:ring-blue-500 cursor-pointer"
						/>
						<label htmlFor="warp_enabled" className="block text-sm font-medium cursor-pointer">
							{t('enable_cloudflare_warp') || 'Enable Cloudflare WARP'}
						</label>
					</div>
				</div>
                <div className="flex justify-end">
                    <Button disabled={updating} onClick={handleSave} size="sm" className="flex items-center gap-2">
                        {updating ? <PiSpinner className="animate-spin" /> : <IoSave />} {t('save')}
                    </Button>
                </div>
            </div>

            <form onSubmit={handleHomeSave} aria-labelledby={`${homeFormId}-heading`} className="border-t pt-4 space-y-4">
                <h3 id={`${homeFormId}-heading`} className="font-medium text-sm text-gray-500">{t('home_reality_title')}</h3>
                <p id={`${homeFormId}-help`} className="text-sm text-gray-500">{t('home_reality_help')}</p>
                <p className="text-sm" role="status">
                    {t('status')}: {t(!homeStatus ? 'home_reality_loading' : homeStatus.active ? 'running' : homeStatus.enabled ? 'home_reality_inactive' : 'home_reality_disabled')}
                    {applyState === 'degraded' ? ` — ${t('home_reality_degraded')}` : ''}
                </p>
                <fieldset disabled={applyingHome || !homeStatus} className="space-y-4">
                    <legend className="sr-only">{t('home_reality_title')}</legend>
                    <div className="flex items-center gap-2 min-h-12">
                        <input
                            type="checkbox"
                            id={`${homeFormId}-enabled`}
                            name="enabled"
                            checked={homeEnabled}
                            onChange={event => setHomeEnabled(event.target.checked)}
                            aria-describedby={`${homeFormId}-help`}
                            className="w-4 h-4 cursor-pointer"
                        />
                        <label htmlFor={`${homeFormId}-enabled`} className="text-sm font-medium cursor-pointer py-3">{t('home_reality_enable')}</label>
                    </div>
                    <div>
                        <label htmlFor={`${homeFormId}-address`} className="block text-sm font-medium mb-1">{t('home_reality_address')}</label>
                        <Input
                            id={`${homeFormId}-address`}
                            name="listen_ipv6"
                            value={homeAddress}
                            onChange={event => setHomeAddress(event.target.value)}
                            disabled={!homeEnabled}
                            required={homeEnabled}
                            autoComplete="off"
                            autoCorrect="off"
                            autoCapitalize="none"
                            spellCheck={false}
                            dir="ltr"
                            aria-describedby={`${homeFormId}-help`}
                            className="min-h-12 text-base"
                        />
                    </div>
                    <div>
                        <label htmlFor={`${homeFormId}-port`} className="block text-sm font-medium mb-1">{t('home_reality_port')}</label>
                        <Input
                            id={`${homeFormId}-port`}
                            name="listen_port"
                            type="number"
                            min="1"
                            max="65535"
                            step="1"
                            value={homePort}
                            onChange={event => setHomePort(event.target.value)}
                            disabled={!homeEnabled}
                            required={homeEnabled}
                            dir="ltr"
                            className="min-h-12 text-base"
                        />
                    </div>
                    <div className="flex justify-end">
                        <Button type="submit" className="min-h-12 flex items-center gap-2">
                            {applyingHome ? <PiSpinner className="animate-spin" aria-hidden="true" /> : <IoSave aria-hidden="true" />} {t('home_reality_save')}
                        </Button>
                    </div>
                </fieldset>
                <div aria-live="polite" className="text-sm">
                    {homeFeedback?.success ? <p>{t('home_reality_saved')}</p> : null}
                    {homeFeedback && !homeFeedback.success ? (
                        <div>
                            <p>{homeFeedback.message || t('home_reality_failed')}</p>
                            <p>{t(homeFeedback.restored === true ? 'home_reality_restored' : homeFeedback.restored === false ? 'home_reality_not_restored' : 'home_reality_recovery_unknown')}</p>
                        </div>
                    ) : null}
                </div>
            </form>

            <div className="border-t pt-4">
                <h3 className="font-medium text-sm text-gray-500 mb-2">{t('danger_zone')}</h3>
                <div className='rounded-lg overflow-hidden border cursor-pointer bg-white hover:bg-red-50 border-red-100 transition-colors' onClick={handleReset}>
                    <div className='flex items-center justify-between p-3'>
                        <div className="flex items-center gap-2 text-red-600 font-medium">
                            {resetting ? <PiSpinner className="animate-spin" /> : null}
                            {t('factory_reset')}
                        </div>
                        <IoChevronForward className="text-red-400 rtl:rotate-180" />
                    </div>
                </div>
            </div>
        </div>
    )
}
