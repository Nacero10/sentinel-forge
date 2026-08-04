import { create } from "zustand";

export type ViewerRole = "analyst" | "manager";

interface UiState {
  sidebarOpen: boolean;
  commandOpen: boolean;
  viewerRole: ViewerRole;
  setSidebarOpen: (open: boolean) => void;
  setCommandOpen: (open: boolean) => void;
  setViewerRole: (role: ViewerRole) => void;
}

export const useUiStore = create<UiState>((set) => ({
  sidebarOpen: false,
  commandOpen: false,
  viewerRole: "analyst",
  setSidebarOpen: (sidebarOpen) => set({ sidebarOpen }),
  setCommandOpen: (commandOpen) => set({ commandOpen }),
  setViewerRole: (viewerRole) => set({ viewerRole }),
}));
