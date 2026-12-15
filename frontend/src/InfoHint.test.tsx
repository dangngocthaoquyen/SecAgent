import {act, fireEvent, render, screen} from '@testing-library/react';
import {expect, it, vi} from 'vitest';
import InfoHint from './InfoHint';

it('shows supporting text on hover and lets the pointer enter the tooltip', () => {
  vi.useFakeTimers();
  try {
    render(<InfoHint label="Connection limits" showLabel>Connection does not verify an action.</InfoHint>);
    const trigger = screen.getByRole('button', {name: 'About Connection limits'});
    expect(screen.getByText('Connection limits')).toBeVisible();
    expect(screen.queryByRole('tooltip')).not.toBeInTheDocument();
    fireEvent.mouseEnter(trigger);
    expect(screen.getByRole('tooltip')).toHaveTextContent('Connection does not verify an action.');
    fireEvent.mouseLeave(trigger);
    fireEvent.mouseEnter(screen.getByRole('tooltip'));
    act(() => vi.advanceTimersByTime(200));
    expect(screen.getByRole('tooltip')).toBeVisible();
    fireEvent.mouseLeave(screen.getByRole('tooltip'));
    act(() => vi.advanceTimersByTime(200));
    expect(screen.queryByRole('tooltip')).not.toBeInTheDocument();
  } finally { vi.useRealTimers(); }
});

it('exposes a description on focus, pins on click and dismisses on Escape or blur', () => {
  render(<><InfoHint label="External provider">Details may leave this workspace.</InfoHint><button>Next control</button></>);
  const trigger = screen.getByRole('button', {name: 'About External provider'});
  expect(trigger).toHaveAccessibleDescription('Details may leave this workspace.');
  fireEvent.focus(trigger);
  expect(trigger).toHaveAttribute('aria-expanded', 'true');
  fireEvent.click(trigger);
  expect(screen.getByRole('tooltip')).toBeVisible();
  fireEvent.keyDown(trigger, {key: 'Escape'});
  expect(trigger).toHaveAttribute('aria-expanded', 'false');
  fireEvent.click(trigger);
  expect(screen.getByRole('tooltip')).toBeVisible();
  fireEvent.blur(trigger);
  expect(screen.queryByRole('tooltip')).not.toBeInTheDocument();
});

it('does not submit its containing form and closes on outside pointer input', () => {
  const submit = vi.fn(event => event.preventDefault());
  render(<form onSubmit={submit}><InfoHint label="Save meaning">All populated fields are confirmed.</InfoHint><input aria-label="Draft"/></form>);
  fireEvent.click(screen.getByRole('button', {name: 'About Save meaning'}));
  expect(submit).not.toHaveBeenCalled();
  expect(screen.getByRole('tooltip')).toBeVisible();
  fireEvent.pointerDown(screen.getByRole('textbox'));
  expect(screen.queryByRole('tooltip')).not.toBeInTheDocument();
});
