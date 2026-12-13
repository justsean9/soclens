import { Component, type ErrorInfo, type ReactNode } from "react";

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  errorMessage: string;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = { hasError: false, errorMessage: "" };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      errorMessage: error?.message ? String(error.message).slice(0, 240) : "Unexpected rendering error",
    };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error("SOCLens UI ErrorBoundary caught error:", error, info.componentStack);
  }

  private handleReset = () => {
    this.setState({ hasError: false, errorMessage: "" });
  };

  private handleReload = () => {
    window.location.reload();
  };

  render() {
    if (this.state.hasError) {
      return (
        <div
          role="alert"
          className="flex min-h-screen flex-col items-center justify-center bg-canvas p-6 text-foreground"
        >
          <div className="w-full max-w-md rounded-lg border border-destructive/40 bg-panel p-6 shadow-lg">
            <h1 className="text-base font-semibold text-bright">Something went wrong</h1>
            <p className="mt-2 text-xs text-muted-foreground">
              SOCLens encountered an unexpected UI error. You can try recovering the view or reloading the application.
            </p>
            {this.state.errorMessage && (
              <pre className="mt-3 max-h-28 overflow-auto rounded border border-border bg-deep p-2 font-mono text-[11px] text-destructive-bright">
                {this.state.errorMessage}
              </pre>
            )}
            <div className="mt-4 flex items-center gap-2">
              <button
                type="button"
                onClick={this.handleReset}
                className="rounded border border-border bg-btn px-3 py-1.5 text-xs font-medium text-bright hover:bg-hover"
              >
                Try Again
              </button>
              <button
                type="button"
                onClick={this.handleReload}
                className="rounded border border-primary-border bg-btn-primary-bg px-3 py-1.5 text-xs font-medium text-btn-primary-fg hover:bg-btn-primary-hover"
              >
                Reload App
              </button>
            </div>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
