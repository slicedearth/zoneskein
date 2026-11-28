import { useEffect, useRef, useState } from 'react';

interface CopyButtonProps {
  readonly disabled?: boolean;
  readonly feedbackKey?: string;
  readonly label?: string;
  readonly resolveText?: () => string;
  readonly text: string;
}

interface CopyFeedback {
  readonly state: 'copied' | 'failed';
  readonly text: string;
}

export function CopyButton({
  disabled = false,
  feedbackKey,
  label = 'Copy',
  resolveText,
  text,
}: CopyButtonProps) {
  const [feedback, setFeedback] = useState<CopyFeedback | null>(null);
  const timeout = useRef<number | undefined>(undefined);

  useEffect(
    () => () => {
      window.clearTimeout(timeout.current);
    },
    [],
  );

  async function copy() {
    if (disabled) return;
    let copiedText = text;
    try {
      copiedText = resolveText?.() ?? text;
      await navigator.clipboard.writeText(copiedText);
      setFeedback({ state: 'copied', text: feedbackKey ?? copiedText });
    } catch {
      setFeedback({ state: 'failed', text: feedbackKey ?? copiedText });
    }
    window.clearTimeout(timeout.current);
    timeout.current = window.setTimeout(
      () =>
        setFeedback((current) =>
          current?.text === (feedbackKey ?? copiedText) ? null : current,
        ),
      1800,
    );
  }

  const state = disabled || feedback?.text !== (feedbackKey ?? text) ? 'idle' : feedback.state;
  const visible = state === 'copied' ? 'Copied' : state === 'failed' ? 'Copy failed' : label;
  return (
    <span>
      <button
        className="quiet-button"
        type="button"
        disabled={disabled}
        onClick={() => void copy()}
      >
        {visible}
      </button>
      <span className="visually-hidden" role="status" aria-live="polite">
        {state === 'copied'
          ? `${label} succeeded.`
          : state === 'failed'
            ? `${label} failed.`
            : ''}
      </span>
    </span>
  );
}
