import type {
  InputHTMLAttributes,
  ReactNode,
  SelectHTMLAttributes,
} from 'react';
import { FaIcon } from '../FaIcon';

const INPUT_BASE =
  'w-full px-3 py-2 text-sm rounded-xl border border-stone-200 dark:border-white/[0.1] bg-stone-50 dark:bg-[#0E0E10] text-stone-900 dark:text-[#F3F1EE] placeholder:text-stone-400 dark:placeholder:text-[#6B6A68] focus:outline-none focus:ring-2 focus:ring-[#EA4C18]/35 focus:border-[#EA4C18]';

export interface FormFieldProps {
  id: string;
  label: ReactNode;
  children: ReactNode;
  className?: string;
}

export function FormField({
  id,
  label,
  children,
  className = '',
}: FormFieldProps) {
  return (
    <div className={className}>
      <label
        htmlFor={id}
        className="block text-xs font-medium text-stone-600 dark:text-[#B8B6B2] mb-1"
      >
        {label}
      </label>
      {children}
    </div>
  );
}

export interface TextInputProps extends InputHTMLAttributes<HTMLInputElement> {
  id: string;
  label?: ReactNode;
  mono?: boolean;
  wrapperClassName?: string;
}

export function TextInput({
  id,
  label,
  mono = false,
  wrapperClassName = '',
  className = '',
  ...props
}: TextInputProps) {
  const inputEl = (
    <input
      id={id}
      className={`${INPUT_BASE} ${mono ? 'font-mono' : ''} ${className}`}
      {...props}
    />
  );

  if (!label) return inputEl;

  return (
    <FormField id={id} label={label} className={wrapperClassName}>
      {inputEl}
    </FormField>
  );
}

export interface SelectOption {
  value: string;
  label: string;
}

export interface SelectInputProps
  extends SelectHTMLAttributes<HTMLSelectElement> {
  id: string;
  label?: ReactNode;
  options?: SelectOption[];
  wrapperClassName?: string;
}

export function SelectInput({
  id,
  label,
  options,
  children,
  wrapperClassName = '',
  className = '',
  ...props
}: SelectInputProps) {
  const selectEl = (
    <select id={id} className={`${INPUT_BASE} ${className}`} {...props}>
      {options
        ? options.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))
        : children}
    </select>
  );

  if (!label) return selectEl;

  return (
    <FormField id={id} label={label} className={wrapperClassName}>
      {selectEl}
    </FormField>
  );
}

export interface SearchInputProps {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  ariaLabel?: string;
  className?: string;
}

export function SearchInput({
  value,
  onChange,
  placeholder = 'Search...',
  ariaLabel = 'Search',
  className = '',
}: SearchInputProps) {
  return (
    <div className={`relative flex-1 min-w-[200px] ${className}`}>
      <FaIcon
        icon="magnifying-glass"
        className="w-3.5 h-3.5 text-stone-400 dark:text-[#8E8D8A] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
      />
      <input
        type="text"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        aria-label={ariaLabel}
        className="w-full pl-9 pr-3 py-2 text-sm rounded-xl border border-stone-200 dark:border-white/[0.1] bg-white dark:bg-[#1D1D20] text-stone-900 dark:text-[#F3F1EE] placeholder:text-stone-400 dark:placeholder:text-[#6B6A68] focus:outline-none focus:ring-2 focus:ring-[#EA4C18]/35 focus:border-[#EA4C18]"
      />
    </div>
  );
}

export interface CheckboxFieldProps
  extends Omit<InputHTMLAttributes<HTMLInputElement>, 'type'> {
  label: ReactNode;
  wrapperClassName?: string;
}

export function CheckboxField({
  id,
  label,
  wrapperClassName = '',
  className = '',
  disabled,
  ...props
}: CheckboxFieldProps) {
  return (
    <label
      htmlFor={id}
      className={`inline-flex items-center gap-2 text-xs text-stone-700 dark:text-[#B8B6B2] select-none ${
        disabled ? 'opacity-50 cursor-not-allowed' : 'cursor-pointer'
      } ${wrapperClassName}`}
    >
      <input
        id={id}
        type="checkbox"
        disabled={disabled}
        className={`w-4 h-4 rounded border-stone-300 dark:border-white/[0.2] accent-[#EA4C18] disabled:opacity-40 ${className}`}
        {...props}
      />
      <span>{label}</span>
    </label>
  );
}
