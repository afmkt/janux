import { InputLabel, PinInput } from '@mantine/core'

interface TotpInputProps {
  value: string
  onChange: (value: string) => void
  /**
   * Fires when the code first reaches full length — on the keystroke or
   * paste that completes it, once per completion (PinInput re-arms the flag
   * when the value shortens again). The completed code is passed in because
   * the parent's state may not have committed yet when this fires.
   */
  onComplete?: (value: string) => void
  disabled?: boolean
  label?: string
  length?: number
}

/**
 * Authenticator-code entry shared by the login page and the admin console:
 * Mantine's PinInput with TOTP defaults — six digit boxes, numeric keypad,
 * `autocomplete="one-time-code"`, auto-advance and paste distribution.
 */
export function TotpInput({
  value,
  onChange,
  onComplete,
  disabled,
  label,
  length = 6,
}: TotpInputProps) {
  // The boxes are a fixed-width cluster: center them in the container they
  // land in — the login accordion panel is wide, while the console rows size
  // this wrapper to its content, where the centering is a no-op.
  return (
    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center' }}>
      {label ? (
        <InputLabel labelElement="div" mb={4}>
          {label}
        </InputLabel>
      ) : null}
      <PinInput
        length={length}
        type="number"
        inputMode="numeric"
        value={value}
        onChange={onChange}
        onComplete={onComplete}
        disabled={disabled}
        ariaLabel={label ?? 'Authenticator code'}
      />
    </div>
  )
}