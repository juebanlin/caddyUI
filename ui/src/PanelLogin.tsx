import { IconUserCircle } from "@tabler/icons-react";
import { type FormEvent, type ReactNode, useEffect, useState } from "react";
import { Dropdown, Modal } from "react-bootstrap";

async function accountRequest(action: "login" | "password" | "logout", body = {}) {
	const response = await fetch(`/api/auth/${action}`, {
		method: "POST",
		headers: { "X-Caddy-UI": "1", "Content-Type": "application/json" },
		body: JSON.stringify(body),
	});
	if (action === "logout" && response.status === 401) return;
	if (!response.ok) throw new Error((await response.text()).trim() || "操作失败，请稍后重试");
	return response;
}

function PasswordForm({ change = false, notice = "" }: { change?: boolean; notice?: string }) {
	const [error, setError] = useState("");
	const [busy, setBusy] = useState(false);
	async function submit(event: FormEvent<HTMLFormElement>) {
		event.preventDefault();
		const data = new FormData(event.currentTarget);
		if (change && data.get("newPassword") !== data.get("confirm")) {
			setError("两次输入的新密码不一致");
			return;
		}
		setBusy(true);
		setError("");
		try {
			const response = await accountRequest(change ? "password" : "login", {
				username: "admin",
				password: data.get("password"),
				newPassword: data.get("newPassword"),
			});
			if (change) {
				const warning = response?.headers.has("X-Initial-Password-File") ? "请手动移除初始密码文件。" : "";
				sessionStorage.setItem("panelNotice", `密码已修改，所有会话已退出。${warning}请重新登录。`);
			}
			window.location.reload();
		} catch (err) {
			setError(err instanceof Error ? err.message : "请求失败，请重试");
			setBusy(false);
		}
	}
	return (
		<form onSubmit={submit}>
			{notice && (
				<div className="alert alert-success" role="status">
					{notice}
				</div>
			)}
			<label className="form-label" htmlFor="panel-user">
				管理员账号
			</label>
			<input id="panel-user" className="form-control mb-3" value="admin" autoComplete="username" readOnly />
			<label className="form-label" htmlFor="panel-password">
				{change ? "当前密码" : "密码"}
			</label>
			<input
				className="form-control mb-3"
				id="panel-password"
				name="password"
				type="password"
				autoComplete="current-password"
				required
			/>
			{change ? (
				<>
					<label className="form-label" htmlFor="panel-new">
						新密码
					</label>
					<input
						className="form-control"
						id="panel-new"
						name="newPassword"
						type="password"
						autoComplete="new-password"
						required
						minLength={8}
					/>
					<small className="form-hint mb-3">至少 8 个字符，最多 72 字节。修改后所有设备需重新登录。</small>
					<label className="form-label" htmlFor="panel-confirm">
						确认新密码
					</label>
					<input
						className="form-control mb-3"
						id="panel-confirm"
						name="confirm"
						type="password"
						autoComplete="new-password"
						required
						minLength={8}
					/>
				</>
			) : (
				<p className="text-secondary small">
					首次登录时，请使用配置的初始密码，或从容器内的 <code>/config/initial-admin-password</code>{" "}
					读取随机密码。
				</p>
			)}
			{error && (
				<p className="text-danger" role="alert">
					{error}
				</p>
			)}
			<button className="btn btn-primary w-100" type="submit" disabled={busy}>
				{change ? "保存新密码" : "登录"}
			</button>
		</form>
	);
}

export function PanelLogin({ children }: { children: ReactNode }) {
	const [state, setState] = useState<"loading" | "login" | "ready" | "error">("loading");
	const [notice] = useState(() => sessionStorage.getItem("panelNotice") || "");
	useEffect(() => {
		sessionStorage.removeItem("panelNotice");
		const controller = new AbortController();
		fetch("/api/auth/session", { signal: controller.signal, cache: "no-store" })
			.then(async (res) => {
				if (!res.ok) throw new Error();
				const data = await res.json();
				if (!controller.signal.aborted) setState(data.authenticated === true ? "ready" : "login");
			})
			.catch(() => {
				if (!controller.signal.aborted) setState("error");
			});
		return () => controller.abort();
	}, []);
	if (state === "ready") return children;
	if (state === "loading") return null;
	return (
		<main className="page page-center">
			<div className="container-tight py-4">
				<div className="card card-body p-4">
					<img
						className="mx-auto mb-3 rounded bg-dark p-2"
						src="/images/caddy.svg"
						width={52}
						height={52}
						alt=""
					/>
					<h1 className="h2 text-center mb-4">Caddy UI 管理面板</h1>
					{state === "login" ? (
						<PasswordForm notice={notice} />
					) : (
						<>
							<p role="alert">无法连接管理服务，请检查容器日志。</p>
							<button type="button" className="btn" onClick={() => window.location.reload()}>
								重试
							</button>
						</>
					)}
				</div>
			</div>
		</main>
	);
}

export function PanelAccount() {
	const [change, setChange] = useState(false);
	async function logout() {
		try {
			await accountRequest("logout");
			window.location.reload();
		} catch {
			window.alert("退出失败，请检查连接后重试");
		}
	}
	return (
		<>
			<Dropdown align="end" className="nav-item">
				<Dropdown.Toggle variant="link" className="nav-link" aria-label="管理员菜单">
					<IconUserCircle />
				</Dropdown.Toggle>
				<Dropdown.Menu>
					<Dropdown.Header>admin</Dropdown.Header>
					<Dropdown.Item onClick={() => setChange(true)}>修改密码</Dropdown.Item>
					<Dropdown.Item onClick={logout}>退出登录</Dropdown.Item>
				</Dropdown.Menu>
			</Dropdown>
			<Modal show={change} onHide={() => setChange(false)} centered>
				<Modal.Header closeButton>
					<Modal.Title>修改管理密码</Modal.Title>
				</Modal.Header>
				<Modal.Body>
					<PasswordForm change />
				</Modal.Body>
			</Modal>
		</>
	);
}
