export interface PopupViewState {
  readonly enabled: boolean;
  readonly activeSessions: number;
  readonly ownerReviewGroups: number;
  readonly telemetryMode: "off" | "standard" | "full";
}

export function formatPopupStatus(state: PopupViewState): string {
  if (!state.enabled) {
    return "paused";
  }
  if (state.ownerReviewGroups > 0) {
    return `ready (${state.activeSessions} active, ${state.ownerReviewGroups} owner review)`;
  }
  return `ready (${state.activeSessions} active)`;
}
