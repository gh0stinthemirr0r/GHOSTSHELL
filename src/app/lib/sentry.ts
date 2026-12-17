// GHOSTSHELL privacy default (F-807): crash reporting is OFF unless an operator
// explicitly supplies their own Sentry-compatible endpoint. The upstream Tabby
// DSN has been removed so a fork never reports to the upstream project.
const dsn = process.env.GHOSTSHELL_SENTRY_DSN

if (dsn && !process.env.GHOSTSHELL_DEV) {
    const { init } = String(process.type) === 'main' ? require('@sentry/electron/dist/main') : require('@sentry/electron/dist/renderer')
    let release = null
    try {
        release = require('electron').app.getVersion()
    } catch {
        release = require('@electron/remote').app.getVersion()
    }
    init({
        dsn,
        release,
        integrations (integrations) {
            return integrations.filter(integration => integration.name !== 'Breadcrumbs')
        },
    })
}
