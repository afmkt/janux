import { Button } from '@mantine/core'
import { BrandMount } from '../shared/Brand'
import { ThemeProvider } from '../shared/providers'


function App() {
    return (
        <ThemeProvider>
            <BrandMount />
            <Button>OK</Button>
        </ThemeProvider>
    )
}

export default App