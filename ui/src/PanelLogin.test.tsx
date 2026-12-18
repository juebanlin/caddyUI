import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { PanelAccount, PanelLogin } from "./PanelLogin";

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
});

it("requires a session before mounting the dashboard and reports rejected login", async () => {
	const request = vi
		.fn()
		.mockResolvedValueOnce(Response.json({ authenticated: false }))
		.mockResolvedValueOnce(new Response("账号或密码错误", { status: 401 }));
	vi.stubGlobal("fetch", request);
	render(<PanelLogin>管理内容</PanelLogin>);
	expect(screen.queryByText("管理内容")).toBeNull();
	const password = await screen.findByLabelText("密码");
	fireEvent.change(password, { target: { value: "wrong" } });
	fireEvent.click(screen.getByRole("button", { name: "登录" }));
	expect((await screen.findByRole("alert")).textContent).toContain("账号或密码错误");
	expect(request).toHaveBeenLastCalledWith(
		"/api/auth/login",
		expect.objectContaining({
			method: "POST",
			headers: expect.objectContaining({ "X-Caddy-UI": "1" }),
			body: JSON.stringify({ username: "admin", password: "wrong", newPassword: null }),
		}),
	);
	expect(screen.queryByText("管理内容")).toBeNull();
});

it("shows the account menu and rejects mismatched confirmation before posting", async () => {
	const request = vi.fn().mockResolvedValueOnce(Response.json({ authenticated: true }));
	vi.stubGlobal("fetch", request);
	render(
		<PanelLogin>
			<PanelAccount />
		</PanelLogin>,
	);
	fireEvent.click(await screen.findByLabelText("管理员菜单"));
	fireEvent.click(await screen.findByText("修改密码"));
	for (const label of ["当前密码", "新密码", "确认新密码"]) {
		fireEvent.change(await screen.findByLabelText(label), { target: { value: `test-password-${label}` } });
	}
	fireEvent.click(screen.getByText("保存新密码"));
	expect((await screen.findByRole("alert")).textContent).toContain("两次输入的新密码不一致");
	expect(request).toHaveBeenCalledTimes(1);
});
