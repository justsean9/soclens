import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function isErrorBannerMessage(msg: string): boolean {
  return (
    /^(failed|error|could not|invalid|cannot)\b/i.test(msg.trim()) ||
    /\b(failed|error):/i.test(msg)
  );
}
