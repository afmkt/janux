import { Component, type ErrorInfo, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Alert, Button, Container, Stack, Text } from '@mantine/core'

interface ErrorBoundaryProps {
  children: ReactNode
  /**
   * When this value changes, a captured error is cleared and the children
   * re-render. The console passes the active route as the key, so navigating
   * to a different section recovers from a crashed panel without a reload.
   */
  resetKey?: string
}

interface ErrorBoundaryState {
  error: Error | null
}

/**
 * Last-resort render guard. React unmounts the whole tree on an uncaught
 * render error — which presented as a fully blank console (header and nav
 * included) when a panel threw mid-render, e.g. Mantine's <Select> rejecting
 * option rows without a `value` property. This boundary catches render and
 * lifecycle errors below it and shows a readable notice with a way back.
 *
 * It deliberately does NOT cover event handlers or async failures — those
 * surface through the panels' own error state (ErrorAlert / useCrud).
 *
 * Two placements share this component:
 * - inline, around the active section's content (chrome stays alive, the
 *   notice renders in the main area, `resetKey` recovers on navigation);
 * - at the app root as the final net, so nothing can ever blank the page.
 */
export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { error: null }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { error }
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    // There is no telemetry channel from the console — leave the stack where
    // a developer with devtools open will find it.
    console.error('[janux-admin] uncaught render error:', error, info.componentStack)
  }

  componentDidUpdate(prevProps: ErrorBoundaryProps): void {
    if (this.state.error !== null && prevProps.resetKey !== this.props.resetKey) {
      this.setState({ error: null })
    }
  }

  render(): ReactNode {
    if (this.state.error === null) return this.props.children
    return <CrashNotice error={this.state.error} />
  }
}

/** The visible half of the boundary: translated notice + a reload path. */
function CrashNotice({ error }: { error: Error }) {
  const { t } = useTranslation()
  const reload = () => {
    // Land on `account` — the one panel every role may open — so the reload
    // cannot bounce straight back into whatever just crashed.
    window.location.hash = 'account'
    window.location.reload()
  }
  return (
    <Container size="sm" py="xl">
      <Stack gap="md">
        <Alert color="red" title={t('admin.crash.title')}>
          <Stack gap="xs">
            <Text size="sm">{t('admin.crash.body')}</Text>
            {/* The raw message is the only diagnostic the operator can pass
                on; the full stack stays in the browser console. */}
            <Text size="sm" c="dimmed" style={{ overflowWrap: 'anywhere' }}>
              {error.message}
            </Text>
          </Stack>
        </Alert>
        <Button onClick={reload}>{t('admin.crash.reload')}</Button>
      </Stack>
    </Container>
  )
}