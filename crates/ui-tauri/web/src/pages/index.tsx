import type { ReactNode } from "react";
import type { Actions, PageName, Snapshot } from "../bridge";
import { Apps } from "./apps";
import { Baits } from "./baits";
import { History } from "./history";
import { Overview } from "./overview";
import { Settings } from "./settings";
import { Sites } from "./sites";

export type ViewProps = {
  s: Snapshot;
  actions: Actions;
  go: (page: PageName) => void;
  /** Connected with administrator rights, so settings can change. */
  manage: boolean;
};

export const pages: Record<PageName, (props: ViewProps) => ReactNode> = {
  Overview,
  Baits,
  Sites,
  Apps,
  History,
  Settings,
};
