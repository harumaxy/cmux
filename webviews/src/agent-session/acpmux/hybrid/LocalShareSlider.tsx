// How much of this Mac AutoCloud may use (Leo, 2026-11-29: "a cohesively styled, maybe globally
// accessible slider of sorts saying how much of your existing computer you want autocloud to be
// allowed to use? say like minimum 1%, maximum 99%"). One control for Session Info (in Remote
// Control's place) and Settings, never the sidebar ("dont put slider on teh sidebar"). It only
// draws and reports: the number lives in Rust (`cmux config get autocloud.localShare`), which
// clamps it and decides what runs where; the page shows what it is told and hands a release back.
// The track is the reasoning slider's own (composerControls.css `.acpmux-effort-*`), so the
// popover has one slider look.
import { useState, type CSSProperties } from "react";
import { useT } from "../i18n";
import { Icon } from "../icons/Icon";
import { rowIconSize } from "../icons/iconSize";
import { rangeDrag } from "../../../ui/rangeRelease";
import { Button } from "../../../ui/Button";
import { WithFacts } from "../chips/FactsHoverCard";
import { LOCAL_SHARE_MAX, LOCAL_SHARE_MIN, localShareShown } from "./localShareModel";
// The reasoning slider's sheet; Settings loads this control without the composer.
import "../composerControls.css";
import "./localShareSlider.css";

const ROW_ICON = rowIconSize(12);

/// `minimal`: the reasoning slider's quiet style (its thin-ringed 16 px thumb). `reasoning`: the
/// reasoning slider exactly. `split`: the same track in two parts, this Mac's and Cloud's, each with
/// its number.
export type LocalShareLook = "minimal" | "reasoning" | "split";

export type LocalShareControl = {
  /// The share Rust holds, 1 to 99.
  value: number;
  /// A release: the value the person let go at. Rust writes and clamps it, and sends it back.
  onCommit(value: number): void;
  /// Without a plan the slider is drawn dull and still; a click goes here (the plan's setup).
  locked?: { onClick(): void };
};

export function LocalShareSlider({
  control,
  look = "minimal",
  /// Settings draws the slider without the list's icon column.
  bare = false,
}: {
  control: LocalShareControl;
  look?: LocalShareLook;
  bare?: boolean;
}) {
  const t = useT();
  const { value, onCommit, locked } = control;
  // The thumb follows the hand until Rust answers with a new value; a draft taken against an older
  // value is stale and drops by itself.
  const [draft, setDraft] = useState<{ from: number; to: number }>();
  const live = draft && draft.from === value ? draft.to : undefined;
  const shown = localShareShown(live ?? value);
  const commit = () => {
    if (live !== undefined && live !== localShareShown(value)) onCommit(live);
  };
  const name = t("hybrid.localShare");
  const percent = t("hybrid.localShare.percent", { percent: shown });
  const style = { "--acpmux-effort": (shown - LOCAL_SHARE_MIN) / (LOCAL_SHARE_MAX - LOCAL_SHARE_MIN) } as CSSProperties;
  const split = look === "split";
  return (
    <li
      className="acpmux-local-share"
      data-look={look}
      data-bare={bare ? "" : undefined}
      data-locked={locked ? "" : undefined}
      data-testid="session-info-local-share"
    >
      <WithFacts facts={[{ value: t("hybrid.localShare.help") }]}>
        {(facts) => (
          <div {...facts} className="acpmux-session-info-row acpmux-local-share__head">
            {!bare && <Icon name="machine.mac" size={ROW_ICON} row fit />}
            <span className="acpmux-session-info-row__name">{name}</span>
            {locked ? (
              <Button
                size="sm"
                variant="ghost"
                className="acpmux-session-info-link acpmux-session-info-row__end"
                onClick={locked.onClick}
              >
                {t("hybrid.blocked.no-plan")}
              </Button>
            ) : (
              !split && <span className="acpmux-session-info-row__end acpmux-local-share__value">{percent}</span>
            )}
          </div>
        )}
      </WithFacts>
      <div className="acpmux-local-share__body">
        <div
          className="acpmux-effort-track acpmux-local-share__track"
          data-slider-style={look === "reasoning" ? undefined : "minimal"}
          data-look={look}
          style={style}
        >
          <span className="acpmux-effort-fill" />
          {split ? <span className="acpmux-local-share__rest" /> : <span className="acpmux-effort-thumb" />}
          <input
            className="acpmux-effort-range"
            type="range"
            // Ends a drag whose release the page never hears (rangeRelease.ts).
            {...rangeDrag({ end: commit })}
            min={LOCAL_SHARE_MIN}
            max={LOCAL_SHARE_MAX}
            step={1}
            value={shown}
            disabled={locked !== undefined}
            aria-label={name}
            aria-valuetext={t("hybrid.localShare.valueText", { percent: shown })}
            onChange={(event) => setDraft({ from: value, to: localShareShown(Number(event.target.value)) })}
            onKeyUp={commit}
          />
        </div>
        <div className="acpmux-effort-ends" aria-hidden="true">
          <span>{split ? `${t("hybrid.localShare.mac")} ${percent}` : t("hybrid.localShare.mac")}</span>
          <span>
            {split
              ? `${t("hybrid.localShare.cloud")} ${t("hybrid.localShare.percent", { percent: 100 - shown })}`
              : t("hybrid.localShare.cloud")}
          </span>
        </div>
      </div>
    </li>
  );
}
