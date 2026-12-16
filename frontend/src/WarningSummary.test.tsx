import {act, fireEvent, render, screen, within} from '@testing-library/react';
import {expect, it, vi} from 'vitest';
import WarningSummary from './WarningSummary';

it('renders nothing for zero warnings', () => {
  const {container} = render(<WarningSummary label="Setup" warnings={[null, false, undefined, '']} />);
  expect(container).toBeEmptyDOMElement();
});

it.each([1, 3])('renders exactly one icon and no visible count for %i warnings', count => {
  const {container} = render(<WarningSummary label="Setup" warnings={Array.from({length: count}, (_, i) => `Message ${i + 1}`)} />);
  const button = screen.getByRole('button', {name: `Setup: ${count} warning${count === 1 ? '' : 's'}`});
  expect(button).toHaveTextContent('');
  expect(container.querySelectorAll('.status-icon-warning')).toHaveLength(1);
  expect(screen.queryByRole('region')).not.toBeInTheDocument();
  fireEvent.click(button);
  const panel = screen.getByRole('region');
  expect(panel).toHaveTextContent(`Warnings (${count})`);
  expect(within(panel).getAllByRole('listitem').map(item => item.textContent)).toEqual(Array.from({length: count}, (_, i) => `Message ${i + 1}`));
  fireEvent.click(button);
  expect(screen.queryByRole('region')).not.toBeInTheDocument();
});

it('keeps hover content open while the pointer moves into its panel', () => {
  vi.useFakeTimers();
  try {
    render(<WarningSummary label="Reading" warnings={['Recorded intent is not execution.']} />);
    const button = screen.getByRole('button');
    fireEvent.mouseEnter(button);
    const panel = screen.getByRole('region');
    fireEvent.mouseLeave(button);
    fireEvent.mouseEnter(panel);
    act(() => vi.advanceTimersByTime(200));
    expect(panel).toBeVisible();
    fireEvent.mouseLeave(panel);
    act(() => vi.advanceTimersByTime(200));
    expect(panel).not.toBeVisible();
  } finally { vi.useRealTimers(); }
});

it('supports focus, keyboard entry, Escape and focus return without reopening', () => {
  render(<><WarningSummary label="Evidence" warnings={['Unknown is not zero.']} /><button>Next</button></>);
  const button = screen.getByRole('button', {name: 'Evidence: 1 warning'});
  act(() => button.focus());
  expect(button).toHaveAttribute('aria-expanded', 'true');
  fireEvent.keyDown(button, {key: 'Tab'});
  expect(screen.getByRole('region')).toHaveFocus();
  fireEvent.keyDown(screen.getByRole('region'), {key: 'Escape'});
  expect(button).toHaveFocus();
  expect(button).toHaveAttribute('aria-expanded', 'false');
  expect(screen.queryByRole('region')).not.toBeInTheDocument();
});

it('preserves warning links, text order and context without submitting forms', () => {
  const submit = vi.fn(e => e.preventDefault());
  render(<form onSubmit={submit}><WarningSummary label="Context" warnings={[<>Read <a href="#datasets">dataset metadata</a>.</>, 'Second warning']}><p>Recorded context only.</p></WarningSummary><button>Save</button></form>);
  fireEvent.click(screen.getByRole('button', {name: 'Context: 2 warnings'}));
  const link = screen.getByRole('link');
  act(() => link.focus());
  expect(screen.getByRole('region')).toBeVisible();
  expect(link).toHaveAttribute('href', '#datasets');
  expect(screen.getByRole('region')).toHaveTextContent('Recorded context only.');
  expect(submit).not.toHaveBeenCalled();
  fireEvent.pointerDown(screen.getByRole('button', {name: 'Save'}));
  expect(screen.queryByRole('region')).not.toBeInTheDocument();
});

it('keeps modal warnings in the dialog and consumes Escape before the modal', () => {
  const cancel = vi.fn();
  render(<dialog open onCancel={cancel}><WarningSummary label="Historical policy" warnings={['Report-level degradation does not establish a case-level conclusion.']} /></dialog>);
  fireEvent.click(screen.getByRole('button'));
  expect(screen.getByRole('dialog')).toContainElement(screen.getByRole('region'));
  fireEvent.keyDown(screen.getByRole('region'), {key: 'Escape'});
  expect(cancel).not.toHaveBeenCalled();
  expect(screen.getByRole('dialog')).toBeVisible();
});

it('retains long inert text and duplicate warnings without altering source data', () => {
  const text = '<script>synthetic text only</script> ' + 'Recorded limitation. '.repeat(100);
  render(<WarningSummary label="Long list" warnings={[text, text, ...Array.from({length: 38}, (_, i) => `Context ${i}`)]} />);
  fireEvent.click(screen.getByRole('button'));
  const panel = screen.getByRole('region');
  expect(within(panel).getAllByRole('listitem')).toHaveLength(40);
  expect(panel.querySelector('script')).toBeNull();
  expect(within(panel).getAllByRole('listitem')[0].textContent).toBe(text);
});
