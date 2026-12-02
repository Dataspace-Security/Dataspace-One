import { useState } from "react";
import { CalendarIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Calendar } from "@/components/ui/calendar";
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

function pad(n: number): string {
  return String(n).padStart(2, "0");
}

const HOURS = Array.from({ length: 24 }, (_, i) => pad(i));
const MINUTES = ["00", "15", "30", "45"];

function minuteChoices(current: string): string[] {
  return MINUTES.includes(current) || current === ""
    ? MINUTES
    : [...MINUTES, current].sort();
}

/** A date, opened from the shared calendar. value is YYYY-MM-DD. */
export function DateField({
  id,
  label,
  value,
  onChange,
}: {
  id: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const selected = value ? new Date(`${value}T00:00:00`) : undefined;
  return (
    <div className="field !mb-0">
      <label htmlFor={id}>{label}</label>
      <Popover open={open} onOpenChange={setOpen}>
        <PopoverTrigger asChild>
          <Button
            id={id}
            type="button"
            variant="outline"
            className="h-9 w-full justify-start px-3 font-normal"
          >
            <CalendarIcon className="size-4 opacity-70" />
            {value || "Choose a date"}
          </Button>
        </PopoverTrigger>
        <PopoverContent className="w-auto p-0" align="start">
          <Calendar
            mode="single"
            selected={selected}
            onSelect={(day) => {
              if (!day) return;
              onChange(
                `${day.getFullYear()}-${pad(day.getMonth() + 1)}-${pad(day.getDate())}`,
              );
              setOpen(false);
            }}
          />
        </PopoverContent>
      </Popover>
    </div>
  );
}

/** A local date and time. value is the datetime-local shape YYYY-MM-DDTHH:MM. */
export function DateTimeField({
  id,
  label,
  value,
  onChange,
}: {
  id: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const datePart = value.slice(0, 10);
  const timePart = value.length >= 16 ? value.slice(11, 16) : "09:00";
  const [hour, minute] = timePart.split(":");
  const selected = datePart ? new Date(`${datePart}T00:00:00`) : undefined;

  const write = (day: string, hh: string, mm: string) => {
    onChange(`${day}T${hh}:${mm}`);
  };

  return (
    <div className="field !mb-0">
      <label htmlFor={id}>{label}</label>
      <Popover open={open} onOpenChange={setOpen}>
        <PopoverTrigger asChild>
          <Button
            id={id}
            type="button"
            variant="outline"
            className="h-9 w-full justify-start px-3 font-normal"
          >
            <CalendarIcon className="size-4 opacity-70" />
            {datePart ? `${datePart} ${timePart}` : "Choose a date and time"}
          </Button>
        </PopoverTrigger>
        <PopoverContent className="w-auto p-0" align="start">
          <Calendar
            mode="single"
            selected={selected}
            onSelect={(day) => {
              if (!day) return;
              write(
                `${day.getFullYear()}-${pad(day.getMonth() + 1)}-${pad(day.getDate())}`,
                hour || "09",
                minute || "00",
              );
            }}
          />
          <div className="flex items-center gap-2 border-t border-border p-3">
            <span className="text-xs text-muted-foreground">Time</span>
            <Select
              value={hour || "09"}
              onValueChange={(hh) =>
                write(datePart || today(), hh, minute || "00")
              }
            >
              <SelectTrigger className="w-[76px]" aria-label="Hour">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {HOURS.map((h) => (
                  <SelectItem key={h} value={h}>
                    {h}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select
              value={minute || "00"}
              onValueChange={(mm) =>
                write(datePart || today(), hour || "09", mm)
              }
            >
              <SelectTrigger className="w-[76px]" aria-label="Minute">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {minuteChoices(minute || "00").map((m) => (
                  <SelectItem key={m} value={m}>
                    {m}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        </PopoverContent>
      </Popover>
    </div>
  );
}

/** A UTC clock time, HH:MM, in two short dropdowns instead of a full-width clock. */
export function TimeField({
  id,
  label,
  value,
  onChange,
}: {
  id: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
}) {
  const [hour, minute] = value.includes(":") ? value.split(":") : ["", ""];
  const set = (hh: string, mm: string) =>
    onChange(hh && mm ? `${hh}:${mm}` : "");
  return (
    <div className="field !mb-0">
      <label id={`${id}-label`}>{label}</label>
      <div className="flex gap-2" role="group" aria-labelledby={`${id}-label`}>
        <Select
          value={hour || undefined}
          onValueChange={(hh) => set(hh, minute || "00")}
        >
          <SelectTrigger className="w-[84px]" aria-label={`${label}, hour`}>
            <SelectValue placeholder="Hour" />
          </SelectTrigger>
          <SelectContent>
            {HOURS.map((h) => (
              <SelectItem key={h} value={h}>
                {h}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select
          value={minute || undefined}
          onValueChange={(mm) => set(hour || "00", mm)}
        >
          <SelectTrigger className="w-[84px]" aria-label={`${label}, minute`}>
            <SelectValue placeholder="Min" />
          </SelectTrigger>
          <SelectContent>
            {minuteChoices(minute ?? "").map((m) => (
              <SelectItem key={m} value={m}>
                {m}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
    </div>
  );
}

function today(): string {
  const d = new Date();
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}
