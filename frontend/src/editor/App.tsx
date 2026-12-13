import { Button } from '@mantine/core'
import { ThemeProvider } from '../shared/providers'


function App() {
    return (
        <ThemeProvider>
            <Button>OK</Button>
        </ThemeProvider>
    )
}

export default App