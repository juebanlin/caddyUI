import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import * as api from "src/api/backend/base";
import PanelAccessSettings from "./PanelAccessSettings";

vi.mock("src/api/backend/base", () => ({ get: vi.fn(), put: vi.fn() }));
vi.mock("src/hooks", () => ({
	useCertificates: () => ({ data: [{ id: 42, niceName: "panel.example.com", domainNames: ["panel.example.com"] }] }),
}));
const config = {
	mode: "https",
	httpBind: "127.0.0.1",
	httpPort: 8888,
	httpsBind: "0.0.0.0",
	httpsPort: 8443,
	host: "panel.example.com",
	certificateId: 0,
};
beforeEach(() => {
	vi.mocked(api.get).mockResolvedValue({ ...config, warning: "", certificateSource: "internal", recovery: false });
	vi.mocked(api.put).mockResolvedValue(config);
});
afterEach(() => {
	cleanup();
	vi.clearAllMocks();
});

it("switches to mixed mode and submits only settings, not server status", async () => {
	render(<PanelAccessSettings />);
	const mode = await screen.findByLabelText("访问模式");
	expect(screen.queryByLabelText("HTTP 绑定 IP")).toBeNull();
	fireEvent.change(mode, { target: { value: "mixed" } });
	expect((screen.getByLabelText("HTTP 绑定 IP") as HTMLInputElement).value).toBe("127.0.0.1");
	fireEvent.change(screen.getByLabelText("后台证书"), { target: { value: "42" } });
	fireEvent.click(screen.getByRole("button", { name: "保存后台访问设置" }));
	await waitFor(() =>
		expect(api.put).toHaveBeenCalledWith({
			url: "/caddy/panel-access",
			data: { ...config, mode: "mixed", certificateId: 42 },
		}),
	);
	expect(await screen.findByText(/设置已应用/)).toBeTruthy();
});
it("reports a rejected certificate without showing success", async () => {
	vi.mocked(api.put).mockRejectedValue(new Error("证书私钥不匹配"));
	render(<PanelAccessSettings />);
	fireEvent.click(await screen.findByRole("button", { name: "保存后台访问设置" }));
	expect(await screen.findByText(/证书私钥不匹配/)).toBeTruthy();
	expect(screen.queryByText(/设置已应用/)).toBeNull();
});
it("shows fallback warnings and disables editing during recovery", async () => {
	vi.mocked(api.get).mockResolvedValue({
		...config,
		warning: "引用证书不可用，已回退默认内部证书",
		certificateSource: "internal",
		recovery: true,
	});
	render(<PanelAccessSettings />);
	expect(await screen.findByText(/引用证书不可用/)).toBeTruthy();
	expect(screen.getByRole("button", { name: "保存后台访问设置" }).closest("fieldset")?.disabled).toBe(true);
});

it("allows an empty access name and selects the certificate independently", async () => {
	render(<PanelAccessSettings />);
	const host = await screen.findByLabelText(/HTTPS 访问域名或 IP/);
	fireEvent.change(host, { target: { value: "" } });
	fireEvent.change(screen.getByLabelText("后台证书"), { target: { value: "42" } });
	fireEvent.click(screen.getByRole("button", { name: "保存后台访问设置" }));
	await waitFor(() => expect(api.put).toHaveBeenCalledWith({
		url: "/caddy/panel-access", data: { ...config, host: "", certificateId: 42 },
	}));
	const link = await screen.findByRole("link");
	expect(link.getAttribute("href")).toBe(`https://${window.location.hostname}:8443/`);
});

it("retains the server's certificate mismatch warning after a successful save", async () => {
	vi.mocked(api.put).mockResolvedValue({ ...config, certificateId: 42, certificateSource: "selected", recovery: false, warning: "引用证书与访问名称不匹配" });
	render(<PanelAccessSettings />);
	fireEvent.change(await screen.findByLabelText("后台证书"), { target: { value: "42" } });
	fireEvent.click(screen.getByRole("button", { name: "保存后台访问设置" }));
	expect(await screen.findByText("引用证书与访问名称不匹配")).toBeTruthy();
	expect(screen.getByText(/设置已应用/)).toBeTruthy();
});
