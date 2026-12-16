import { HydratedUserPicker } from "./HydratedUserPicker";

interface SplunkEsUserPickerProps {
  value: string;
  disabled?: boolean;
  ariaLabel?: string;
  onChange: (value: string) => void;
  onStatus?: (msg: string) => void;
}

export function SplunkEsUserPicker({
  value,
  disabled = false,
  ariaLabel = "Splunk ES User Profile (Default Owner)",
  onChange,
  onStatus,
}: SplunkEsUserPickerProps) {
  return (
    <HydratedUserPicker
      integrationId="splunk"
      integrationLabel="Splunk & Splunk ES"
      value={value}
      disabled={disabled}
      ariaLabel={ariaLabel}
      onChange={onChange}
      onStatus={onStatus}
    />
  );
}
