package app

import (
	"bytes"
	"image"
	"image/draw"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestFlowExitWithoutAnimation(t *testing.T) {
	for _, mode := range []string{"reduced motion", "paused on blur"} {
		t.Run(mode, func(t *testing.T) {
			m := &mainUI{}
			m.st.UI.PauseOnBlur = true
			rate := ui.NewSignal(int64(0))
			tt := ui.NewTesterWith(func() {
				m.flowView(func() []*coreapi.Connection {
					return []*coreapi.Connection{{
						Metadata:      coreapi.ConnectionMetadata{Process: "client"},
						Chains:        []string{"exit"},
						DownloadSpeed: rate.Get(),
					}}
				})
			}, 800, 320, ui.TesterOptions{ReduceMotion: mode == "reduced motion"})
			defer tt.Close()
			if mode == "paused on blur" {
				tt.SetWindowActive(false)
			}
			const sample = 24<<20 + 100<<10
			idle := tt.Image()
			rate.Set(sample)
			tt.Frame()
			busy := tt.Image()
			rate.Set(0)
			tt.Frame()
			stopped := tt.Image()
			if mode == "paused on blur" {
				tt.SetWindowActive(true)
			} else {
				tt.SetReduceMotion(false)
			}
			rate.Set(sample)
			tt.Frame()
			resumed := tt.Image()
			tt.Advance(200 * time.Millisecond)
			if !tt.FrameRequested() {
				t.Error("animation did not resume")
			}

			// Canvas text isn't in the UI tree. Compare the exit label and lane
			// separately, without assuming a specific font or theme.
			for name, area := range map[string]image.Rectangle{
				"label": image.Rect(600, 135, 800, 190),
				"lane":  image.Rect(500, 145, 570, 175),
			} {
				pixels := func(img *image.RGBA) []byte {
					crop := image.NewRGBA(area)
					draw.Draw(crop, area, img, area.Min, draw.Src)
					return crop.Pix
				}
				initial := pixels(idle)
				if !bytes.Equal(pixels(stopped), initial) {
					t.Errorf("%s did not return to idle", name)
				}
				if name == "label" && !bytes.Equal(pixels(busy), pixels(resumed)) {
					t.Error("animated label did not show the full sample immediately")
				}
				if bytes.Equal(pixels(busy), initial) {
					t.Errorf("%s did not reflect the new rate", name)
				}
			}
		})
	}
}
